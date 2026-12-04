package aws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// EKS: the API calls Teleport's EKS discovery makes, over one cluster that is
// a k3s container. With the AWS OIDC integration, Teleport enrolls a
// discovered cluster by installing the teleport-kube-agent Helm chart into
// it: the Auth Service creates an access entry for the integration's role,
// associates AmazonEKSClusterAdminPolicy, and talks to the cluster's API
// with an EKS token ("k8s-aws-v1." + a presigned sts:GetCallerIdentity URL).
//
// The k3s API server sends those tokens to eksAuthenticate (a webhook
// token authenticator), which maps the token's IAM role to the cluster's
// access entries, as EKS does.

// eksClusterDef is an EKS cluster and the k3s container that is it.
type eksClusterDef struct {
	Name      string
	Region    string
	Version   string
	Container string
	// EndpointHost is the API server's hostname: a Docker network alias of
	// Container, in the same form as EKS endpoints.
	EndpointHost string
	Tags         map[string]string
	Created      time.Time
}

var eksClusters = []eksClusterDef{{
	Name:         "workshop-eks",
	Region:       "us-east-1",
	Version:      "1.33",
	Container:    "eks-demo",
	EndpointHost: "a1b2c3d4e5f60718293a4b5c6d7e8f90.gr7.us-east-1.eks.amazonaws.com",
	Tags:         map[string]string{"env": "dev", "team": "platform"},
	Created:      time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC),
}}

// eksAccessPolicyGroups are the Kubernetes groups the simulator gives an
// access entry for each associated EKS access policy. EKS enforces access
// policies with its own authorizer; here they're groups bound to the
// equivalent ClusterRoles (see eksManifest).
var eksAccessPolicyGroups = map[string]string{
	"AmazonEKSClusterAdminPolicy": "system:masters",
	"AmazonEKSAdminPolicy":        "eks-access-policy:admin",
	"AmazonEKSEditPolicy":         "eks-access-policy:edit",
	"AmazonEKSViewPolicy":         "eks-access-policy:view",
}

type eksAccessEntry struct {
	PrincipalARN string
	Groups       []string
	Username     string
	Type         string
	Tags         map[string]string
	Created      time.Time
	Modified     time.Time
	Policies     map[string]eksPolicyAssociation // by policy ARN
}

type eksPolicyAssociation struct {
	PolicyARN  string
	ScopeType  string
	Namespaces []string
	Associated time.Time
}

// eksStore holds access entries (in memory) and the clusters' CA
// certificates (read from the k3s containers).
type eksStore struct {
	mu      sync.Mutex
	entries map[string]map[string]*eksAccessEntry // cluster -> principal ARN -> entry
	tags    map[string]map[string]string          // extra tags by cluster
	ca      map[string]string                     // cluster -> base64 PEM
}

func newEKSStore() *eksStore {
	return &eksStore{
		entries: map[string]map[string]*eksAccessEntry{},
		tags:    map[string]map[string]string{},
		ca:      map[string]string{},
	}
}

func (s *Server) eksCluster(region, name string) (eksClusterDef, error) {
	for _, c := range eksClusters {
		if c.Region == region && c.Name == name {
			return c, nil
		}
	}
	return eksClusterDef{}, apiError{http.StatusNotFound, "ResourceNotFoundException", "No cluster found for name: " + name + "."}
}

func (c eksClusterDef) arn(account string) string {
	return fmt.Sprintf("arn:aws:eks:%s:%s:cluster/%s", c.Region, account, c.Name)
}

// eksRoute maps a REST request to its action and path parameters.
func eksRoute(method, escapedPath string) (action string, params []string) {
	var parts []string
	for _, p := range strings.Split(strings.Trim(escapedPath, "/"), "/") {
		u, err := url.PathUnescape(p)
		if err != nil {
			return "", nil
		}
		parts = append(parts, u)
	}
	n := len(parts)
	switch {
	case n == 1 && parts[0] == "clusters" && method == http.MethodGet:
		return "ListClusters", nil
	case n == 2 && parts[0] == "clusters" && method == http.MethodGet:
		return "DescribeCluster", parts[1:]
	case n == 3 && parts[0] == "clusters" && parts[2] == "access-entries":
		switch method {
		case http.MethodGet:
			return "ListAccessEntries", parts[1:2]
		case http.MethodPost:
			return "CreateAccessEntry", parts[1:2]
		}
	case n == 4 && parts[0] == "clusters" && parts[2] == "access-entries":
		switch method {
		case http.MethodGet:
			return "DescribeAccessEntry", []string{parts[1], parts[3]}
		case http.MethodPost:
			return "UpdateAccessEntry", []string{parts[1], parts[3]}
		case http.MethodDelete:
			return "DeleteAccessEntry", []string{parts[1], parts[3]}
		}
	case n == 5 && parts[0] == "clusters" && parts[2] == "access-entries" && parts[4] == "access-policies":
		switch method {
		case http.MethodGet:
			return "ListAssociatedAccessPolicies", []string{parts[1], parts[3]}
		case http.MethodPost:
			return "AssociateAccessPolicy", []string{parts[1], parts[3]}
		}
	case n == 6 && parts[0] == "clusters" && parts[2] == "access-entries" && parts[4] == "access-policies" && method == http.MethodDelete:
		return "DisassociateAccessPolicy", []string{parts[1], parts[3], parts[5]}
	case n == 2 && parts[0] == "tags":
		switch method {
		case http.MethodGet:
			return "ListTagsForResource", parts[1:]
		case http.MethodPost:
			return "TagResource", parts[1:]
		case http.MethodDelete:
			return "UntagResource", parts[1:]
		}
	}
	return "", nil
}

func (s *Server) eksHandler(action string) func(http.ResponseWriter, *request) error {
	h, ok := map[string]func(*request, []string) (any, error){
		"ListClusters":                 s.eksListClusters,
		"DescribeCluster":              s.eksDescribeCluster,
		"ListAccessEntries":            s.eksListAccessEntries,
		"CreateAccessEntry":            s.eksCreateAccessEntry,
		"DescribeAccessEntry":          s.eksDescribeAccessEntry,
		"UpdateAccessEntry":            s.eksUpdateAccessEntry,
		"DeleteAccessEntry":            s.eksDeleteAccessEntry,
		"AssociateAccessPolicy":        s.eksAssociateAccessPolicy,
		"ListAssociatedAccessPolicies": s.eksListAssociatedAccessPolicies,
		"DisassociateAccessPolicy":     s.eksDisassociateAccessPolicy,
		"ListTagsForResource":          s.eksListTags,
		"TagResource":                  s.eksTagResource,
		"UntagResource":                s.eksUntagResource,
	}[action]
	if !ok {
		return nil
	}
	return func(w http.ResponseWriter, req *request) error {
		_, params := eksRoute(req.Method, req.URL.EscapedPath())
		out, err := h(req, params)
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json")
		s.writeJSON(w, out)
		return nil
	}
}

func (s *Server) eksListClusters(req *request, _ []string) (any, error) {
	names := []string{}
	for _, c := range eksClusters {
		if c.Region == req.region {
			names = append(names, c.Name)
		}
	}
	return map[string]any{"clusters": names}, nil
}

func (s *Server) eksDescribeCluster(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	status, ca := "CREATING", ""
	if s.docker.running(c.Container) {
		if ca, err = s.eksCA(c); err != nil {
			log.Printf("aws: eks %s: reading the cluster CA from %s: %v", c.Name, c.Container, err)
		} else {
			status = "ACTIVE"
		}
	}
	id := strings.ToUpper(strings.SplitN(c.EndpointHost, ".", 2)[0])
	return map[string]any{"cluster": map[string]any{
		"name":      c.Name,
		"arn":       c.arn(s.cfg.AccountID),
		"createdAt": epoch(c.Created),
		"version":   c.Version,
		"endpoint":  "https://" + c.EndpointHost,
		"roleArn":   fmt.Sprintf("arn:aws:iam::%s:role/workshop-eks-cluster", s.cfg.AccountID),
		"resourcesVpcConfig": map[string]any{
			"subnetIds":              []string{"subnet-0a1b2c3d4e5f60011", "subnet-0a1b2c3d4e5f60012"},
			"securityGroupIds":       []string{},
			"clusterSecurityGroupId": "sg-0a1b2c3d4e5f60021",
			"vpcId":                  "vpc-0123456789abcdef0",
			"endpointPublicAccess":   true,
			"endpointPrivateAccess":  false,
			"publicAccessCidrs":      []string{"0.0.0.0/0"},
		},
		"kubernetesNetworkConfig": map[string]any{"serviceIpv4Cidr": "10.43.0.0/16", "ipFamily": "ipv4"},
		"identity": map[string]any{"oidc": map[string]any{
			"issuer": fmt.Sprintf("https://oidc.eks.%s.amazonaws.com/id/%s", c.Region, id),
		}},
		"status":               status,
		"certificateAuthority": map[string]any{"data": ca},
		"platformVersion":      "eks.10",
		"tags":                 s.eksTags(c),
		"accessConfig":         map[string]any{"authenticationMode": "API_AND_CONFIG_MAP"},
	}}, nil
}

// eksCA returns the k3s server CA certificate, base64 encoded as EKS does.
func (s *Server) eksCA(c eksClusterDef) (string, error) {
	s.eks.mu.Lock()
	ca, ok := s.eks.ca[c.Name]
	s.eks.mu.Unlock()
	if ok {
		return ca, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.docker.exec(ctx, c.Container, []string{"cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt"})
	if err != nil {
		return "", err
	}
	if res.exitCode != 0 || !strings.Contains(res.stdout, "BEGIN CERTIFICATE") {
		return "", fmt.Errorf("no CA certificate yet (exit code %d): %s", res.exitCode, strings.TrimSpace(res.stderr))
	}
	ca = base64.StdEncoding.EncodeToString([]byte(res.stdout))
	s.eks.mu.Lock()
	s.eks.ca[c.Name] = ca
	s.eks.mu.Unlock()
	return ca, nil
}

func (s *Server) eksTags(c eksClusterDef) map[string]string {
	tags := map[string]string{}
	for k, v := range c.Tags {
		tags[k] = v
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	for k, v := range s.eks.tags[c.Name] {
		tags[k] = v
	}
	return tags
}

func (e *eksAccessEntry) json(c eksClusterDef, account string) map[string]any {
	return map[string]any{
		"clusterName":      c.Name,
		"principalArn":     e.PrincipalARN,
		"kubernetesGroups": e.Groups,
		"accessEntryArn":   fmt.Sprintf("arn:aws:eks:%s:%s:access-entry/%s/%s", c.Region, account, c.Name, stableID("", e.PrincipalARN)),
		"createdAt":        epoch(e.Created),
		"modifiedAt":       epoch(e.Modified),
		"tags":             e.Tags,
		"username":         e.Username,
		"type":             e.Type,
	}
}

// accessEntry returns the entry; callers hold s.eks.mu.
func (s *Server) accessEntry(c eksClusterDef, principal string) (*eksAccessEntry, error) {
	e := s.eks.entries[c.Name][principal]
	if e == nil {
		return nil, apiError{http.StatusNotFound, "ResourceNotFoundException",
			fmt.Sprintf("The specified principalArn could not be found. You can view your available access entries with 'list-access-entries'. (%s)", principal)}
	}
	return e, nil
}

func (s *Server) eksListAccessEntries(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	arns := []string{}
	for arn := range s.eks.entries[c.Name] {
		arns = append(arns, arn)
	}
	sort.Strings(arns)
	return map[string]any{"accessEntries": arns}, nil
}

// defaultEKSUsername is the username EKS gives an access entry without one.
func defaultEKSUsername(principal string) string {
	if role, ok := strings.CutPrefix(principal, "arn:aws:iam::"); ok && strings.Contains(role, ":role/") {
		account, name, _ := strings.Cut(role, ":role/")
		return fmt.Sprintf("arn:aws:sts::%s:assumed-role/%s/{{SessionName}}", account, name[strings.LastIndex(name, "/")+1:])
	}
	return principal
}

func (s *Server) eksCreateAccessEntry(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	var in struct {
		PrincipalArn     string            `json:"principalArn"`
		KubernetesGroups []string          `json:"kubernetesGroups"`
		Username         string            `json:"username"`
		Type             string            `json:"type"`
		Tags             map[string]string `json:"tags"`
	}
	if err := readJSON(req, &in); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(in.PrincipalArn, "arn:aws:iam::") {
		return nil, apiError{http.StatusBadRequest, "InvalidParameterException", "The principalArn parameter format is not valid"}
	}
	for _, g := range in.KubernetesGroups {
		if strings.HasPrefix(g, "system:") {
			return nil, apiError{http.StatusBadRequest, "InvalidParameterException", "The kubernetes group name " + g + " is invalid, it cannot start with system:"}
		}
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	if s.eks.entries[c.Name][in.PrincipalArn] != nil {
		return nil, apiError{http.StatusConflict, "ResourceInUseException", "The specified access entry resource is already in use on this cluster."}
	}
	if in.Username == "" {
		in.Username = defaultEKSUsername(in.PrincipalArn)
	}
	if in.Type == "" {
		in.Type = "STANDARD"
	}
	if in.KubernetesGroups == nil {
		in.KubernetesGroups = []string{}
	}
	now := s.now()
	e := &eksAccessEntry{in.PrincipalArn, in.KubernetesGroups, in.Username, in.Type, in.Tags, now, now, map[string]eksPolicyAssociation{}}
	if s.eks.entries[c.Name] == nil {
		s.eks.entries[c.Name] = map[string]*eksAccessEntry{}
	}
	s.eks.entries[c.Name][in.PrincipalArn] = e
	log.Printf("aws: eks %s: created access entry for %s", c.Name, in.PrincipalArn)
	return map[string]any{"accessEntry": e.json(c, s.cfg.AccountID)}, nil
}

func (s *Server) eksDescribeAccessEntry(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	e, err := s.accessEntry(c, p[1])
	if err != nil {
		return nil, err
	}
	return map[string]any{"accessEntry": e.json(c, s.cfg.AccountID)}, nil
}

func (s *Server) eksUpdateAccessEntry(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	var in struct {
		KubernetesGroups []string `json:"kubernetesGroups"`
		Username         string   `json:"username"`
	}
	if err := readJSON(req, &in); err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	e, err := s.accessEntry(c, p[1])
	if err != nil {
		return nil, err
	}
	if in.KubernetesGroups != nil {
		e.Groups = in.KubernetesGroups
	}
	if in.Username != "" {
		e.Username = in.Username
	}
	e.Modified = s.now()
	return map[string]any{"accessEntry": e.json(c, s.cfg.AccountID)}, nil
}

func (s *Server) eksDeleteAccessEntry(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	if _, err := s.accessEntry(c, p[1]); err != nil {
		return nil, err
	}
	delete(s.eks.entries[c.Name], p[1])
	log.Printf("aws: eks %s: deleted access entry for %s", c.Name, p[1])
	return map[string]any{}, nil
}

func (s *Server) eksAssociateAccessPolicy(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	var in struct {
		PolicyArn   string `json:"policyArn"`
		AccessScope struct {
			Type       string   `json:"type"`
			Namespaces []string `json:"namespaces"`
		} `json:"accessScope"`
	}
	if err := readJSON(req, &in); err != nil {
		return nil, err
	}
	name := in.PolicyArn[strings.LastIndex(in.PolicyArn, "/")+1:]
	if _, ok := eksAccessPolicyGroups[name]; !ok || !strings.HasPrefix(in.PolicyArn, "arn:aws:eks::aws:cluster-access-policy/") {
		return nil, apiError{http.StatusBadRequest, "InvalidParameterException", "The specified policyArn is invalid: " + in.PolicyArn}
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	e, err := s.accessEntry(c, p[1])
	if err != nil {
		return nil, err
	}
	a := eksPolicyAssociation{in.PolicyArn, in.AccessScope.Type, in.AccessScope.Namespaces, s.now()}
	e.Policies[in.PolicyArn] = a
	log.Printf("aws: eks %s: associated %s with %s", c.Name, name, e.PrincipalARN)
	return map[string]any{
		"clusterName":            c.Name,
		"principalArn":           e.PrincipalARN,
		"associatedAccessPolicy": a.json(),
	}, nil
}

func (a eksPolicyAssociation) json() map[string]any {
	ns := a.Namespaces
	if ns == nil {
		ns = []string{}
	}
	return map[string]any{
		"policyArn":    a.PolicyARN,
		"accessScope":  map[string]any{"type": a.ScopeType, "namespaces": ns},
		"associatedAt": epoch(a.Associated),
		"modifiedAt":   epoch(a.Associated),
	}
}

func (s *Server) eksListAssociatedAccessPolicies(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	e, err := s.accessEntry(c, p[1])
	if err != nil {
		return nil, err
	}
	list := []any{}
	for _, a := range e.Policies {
		list = append(list, a.json())
	}
	return map[string]any{"clusterName": c.Name, "principalArn": e.PrincipalARN, "associatedAccessPolicies": list}, nil
}

func (s *Server) eksDisassociateAccessPolicy(req *request, p []string) (any, error) {
	c, err := s.eksCluster(req.region, p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	e, err := s.accessEntry(c, p[1])
	if err != nil {
		return nil, err
	}
	delete(e.Policies, p[2])
	return map[string]any{}, nil
}

func (s *Server) clusterForARN(arn string) (eksClusterDef, error) {
	for _, c := range eksClusters {
		if c.arn(s.cfg.AccountID) == arn {
			return c, nil
		}
	}
	return eksClusterDef{}, apiError{http.StatusNotFound, "ResourceNotFoundException", "Resource " + arn + " not found."}
}

func (s *Server) eksListTags(req *request, p []string) (any, error) {
	c, err := s.clusterForARN(p[0])
	if err != nil {
		return nil, err
	}
	return map[string]any{"tags": s.eksTags(c)}, nil
}

func (s *Server) eksTagResource(req *request, p []string) (any, error) {
	c, err := s.clusterForARN(p[0])
	if err != nil {
		return nil, err
	}
	var in struct {
		Tags map[string]string `json:"tags"`
	}
	if err := readJSON(req, &in); err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	if s.eks.tags[c.Name] == nil {
		s.eks.tags[c.Name] = map[string]string{}
	}
	for k, v := range in.Tags {
		s.eks.tags[c.Name][k] = v
	}
	return map[string]any{}, nil
}

func (s *Server) eksUntagResource(req *request, p []string) (any, error) {
	c, err := s.clusterForARN(p[0])
	if err != nil {
		return nil, err
	}
	s.eks.mu.Lock()
	defer s.eks.mu.Unlock()
	for _, k := range req.URL.Query()["tagKeys"] {
		delete(s.eks.tags[c.Name], k)
	}
	return map[string]any{}, nil
}

// eksAuthenticate is the k3s API servers' webhook token authenticator
// (TokenReview), at /_eks/clusters/{name}/authenticate. Like EKS, it
// accepts "k8s-aws-v1." tokens: a presigned sts:GetCallerIdentity URL. The
// caller is the IAM role of the session token in the URL (signatures aren't
// checked), and it gets the username and groups of that role's access entry
// on the cluster, plus the groups of the entry's access policies.
func (s *Server) eksAuthenticate(w http.ResponseWriter, r *http.Request, clusterName string) {
	var review struct {
		APIVersion string `json:"apiVersion"`
		Spec       struct {
			Token string `json:"token"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&review); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respond := func(status map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": review.APIVersion,
			"kind":       "TokenReview",
			"status":     status,
		})
	}
	deny := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		log.Printf("aws: eks %s: token rejected: %s", clusterName, msg)
		respond(map[string]any{"authenticated": false, "error": msg})
	}

	var cluster eksClusterDef
	for _, c := range eksClusters {
		if c.Name == clusterName {
			cluster = c
		}
	}
	if cluster.Name == "" {
		deny("unknown cluster %q", clusterName)
		return
	}
	raw, ok := strings.CutPrefix(review.Spec.Token, "k8s-aws-v1.")
	if !ok {
		deny("not an EKS token")
		return
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		deny("malformed token: %v", err)
		return
	}
	u, err := url.Parse(string(b))
	if err != nil {
		deny("malformed token URL: %v", err)
		return
	}
	q := u.Query()
	if !s.validSTSHost(u.Host) || q.Get("Action") != "GetCallerIdentity" {
		deny("token is not a presigned sts:GetCallerIdentity request (host %s)", u.Host)
		return
	}
	if !slices.Contains(strings.Split(q.Get("X-Amz-SignedHeaders"), ";"), "x-k8s-aws-id") {
		deny("the token's signature doesn't cover x-k8s-aws-id")
		return
	}
	if signed, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date")); err != nil || s.now().After(signed.Add(15*time.Minute)) {
		deny("token is expired")
		return
	}
	sess, ok := decodeSession(q.Get("X-Amz-Security-Token"))
	if !ok || s.now().After(sess.Expires) {
		deny("the token's credentials aren't valid temporary credentials from this account")
		return
	}

	s.eks.mu.Lock()
	entry := s.eks.entries[cluster.Name][sess.Role]
	var username string
	var groups []string
	if entry != nil {
		username = strings.ReplaceAll(entry.Username, "{{SessionName}}", sess.Name)
		groups = slices.Clone(entry.Groups)
		for arn := range entry.Policies {
			groups = append(groups, eksAccessPolicyGroups[arn[strings.LastIndex(arn, "/")+1:]])
		}
	}
	s.eks.mu.Unlock()
	if entry == nil {
		deny("%s has no access entry on cluster %s", sess.Role, cluster.Name)
		return
	}
	sort.Strings(groups)
	groups = slices.Compact(groups)
	log.Printf("aws: eks %s: authenticated %s as %s %v", cluster.Name, sess.Role, username, groups)
	respond(map[string]any{
		"authenticated": true,
		"user": map[string]any{
			"username": username,
			"uid":      "aws-iam-authenticator:" + s.cfg.AccountID + ":" + roleID(sess.Role[strings.LastIndex(sess.Role, "/")+1:]),
			"groups":   groups,
			"extra": map[string][]string{
				"arn":          {sess.Role},
				"sessionName":  {sess.Name},
				"accessKeyId":  {q.Get("X-Amz-Credential")},
				"principalId":  {sess.Role},
				"canonicalArn": {sess.Role},
			},
		},
	})
}

// validSTSHost reports whether host is an STS endpoint: AWS's, or this
// simulator's own (Teleport presigns with AWS_ENDPOINT_URL, which points
// here; EKS would reject such a token).
func (s *Server) validSTSHost(host string) bool {
	if host == "sts.amazonaws.com" || (strings.HasPrefix(host, "sts.") && strings.HasSuffix(host, ".amazonaws.com")) {
		return true
	}
	if u, err := url.Parse(s.cfg.URL); err == nil && u.Host == host {
		return true
	}
	return false
}

// mutate is the mutating admission webhook for pods in the teleport-agent
// namespace, where Teleport installs teleport-kube-agent. It's a workshop
// shim, not an EKS feature: it gives the agent what a real EKS cluster
// wouldn't need, a hosts entry for the proxy's *.localhost name and trust in
// the workshop's mkcert CA (mounted from the k3s node).
func (s *Server) mutate(w http.ResponseWriter, r *http.Request) {
	var review struct {
		APIVersion string `json:"apiVersion"`
		Request    struct {
			UID    string `json:"uid"`
			Object struct {
				Spec struct {
					HostAliases    []json.RawMessage `json:"hostAliases"`
					Volumes        []json.RawMessage `json:"volumes"`
					InitContainers []struct {
						Env          []json.RawMessage `json:"env"`
						VolumeMounts []json.RawMessage `json:"volumeMounts"`
					} `json:"initContainers"`
					Containers []struct {
						Env          []json.RawMessage `json:"env"`
						VolumeMounts []json.RawMessage `json:"volumeMounts"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"object"`
		} `json:"request"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&review); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	spec := review.Request.Object.Spec
	var patch []map[string]any
	add := func(path string, existing bool, value any, item bool) {
		switch {
		case existing && item:
			patch = append(patch, map[string]any{"op": "add", "path": path + "/-", "value": value})
		case item:
			patch = append(patch, map[string]any{"op": "add", "path": path, "value": []any{value}})
		default:
			patch = append(patch, map[string]any{"op": "add", "path": path, "value": value})
		}
	}

	if ips, err := net.LookupHost(s.cfg.EKSProxyContainer); err == nil && len(ips) > 0 {
		alias := map[string]any{"ip": ips[0], "hostnames": []string{s.cfg.EKSProxyHost}}
		add("/spec/hostAliases", spec.HostAliases != nil, alias, true)
	} else {
		log.Printf("aws: eks mutate: can't resolve %s: %v", s.cfg.EKSProxyContainer, err)
	}
	add("/spec/volumes", spec.Volumes != nil, map[string]any{
		"name":     "workshop-mkcert-ca",
		"hostPath": map[string]any{"path": "/mkcert-ca", "type": "Directory"},
	}, true)
	env := map[string]any{"name": "SSL_CERT_DIR", "value": "/etc/ssl/certs:/workshop-mkcert-ca"}
	mount := map[string]any{"name": "workshop-mkcert-ca", "mountPath": "/workshop-mkcert-ca", "readOnly": true}
	for kind, list := range map[string][]struct {
		Env          []json.RawMessage `json:"env"`
		VolumeMounts []json.RawMessage `json:"volumeMounts"`
	}{"containers": spec.Containers, "initContainers": spec.InitContainers} {
		for i, c := range list {
			base := fmt.Sprintf("/spec/%s/%d", kind, i)
			add(base+"/env", c.Env != nil, env, true)
			add(base+"/volumeMounts", c.VolumeMounts != nil, mount, true)
		}
	}
	b, _ := json.Marshal(patch)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"apiVersion": review.APIVersion,
		"kind":       "AdmissionReview",
		"response": map[string]any{
			"uid":       review.Request.UID,
			"allowed":   true,
			"patchType": "JSONPatch",
			"patch":     base64.StdEncoding.EncodeToString(b),
		},
	})
}

// serveEKSWebhook routes /_eks/ requests from the k3s API servers.
func (s *Server) serveEKSWebhook(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodPost && len(parts) == 4 && parts[1] == "clusters" && parts[3] == "authenticate":
		s.eksAuthenticate(w, r, parts[2])
	case r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "mutate":
		s.mutate(w, r)
	default:
		http.NotFound(w, r)
	}
}

// writeEKSManifest writes the Kubernetes manifest k3s applies on start in
// the EKS cluster containers: the access policies' ClusterRoleBindings and
// the mutating webhook (whose caBundle is the simulator's CA).
func (s *Server) writeEKSManifest() error {
	if s.cfg.EKSManifestDir == "" {
		return nil
	}
	ca, err := os.ReadFile(s.cfg.CAFile)
	if err != nil {
		return fmt.Errorf("simulator CA: %w", err)
	}
	var b strings.Builder
	b.WriteString("# Written by the AWS simulator on every start. Don't edit.\n")
	for _, role := range []string{"admin", "edit", "view"} {
		fmt.Fprintf(&b, `---
# The AmazonEKS%[2]sPolicy access policy (see the simulator's EKS token webhook).
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: eks-access-policy-%[1]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %[1]s
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: eks-access-policy:%[1]s
`, role, strings.ToUpper(role[:1])+role[1:])
	}
	fmt.Fprintf(&b, `---
# Workshop shim, not part of EKS: lets teleport-kube-agent reach and trust
# the workshop's Teleport proxy (https://%s).
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: workshop-teleport-agent
webhooks:
  - name: teleport-agent.workshop.simulator
    admissionReviewVersions: [v1]
    sideEffects: None
    failurePolicy: Ignore
    timeoutSeconds: 5
    reinvocationPolicy: Never
    clientConfig:
      url: %s/_eks/mutate
      caBundle: %s
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: teleport-agent
    rules:
      - apiGroups: [""]
        apiVersions: [v1]
        operations: [CREATE]
        resources: [pods]
`, s.cfg.EKSProxyHost, s.cfg.EKSWebhookURL, base64.StdEncoding.EncodeToString(ca))
	if err := os.MkdirAll(s.cfg.EKSManifestDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.cfg.EKSManifestDir, "workshop-eks.yaml"), []byte(b.String()), 0o644)
}
