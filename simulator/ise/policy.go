package ise

// The Device Admin policy OpenAPI: /api/v1/policy/device-admin/policy-set,
// and the rules of each policy set.

import (
	"fmt"
	"net/http"
	"slices"
)

const policySetPath = "/api/v1/policy/device-admin/policy-set"

func (s *Server) policyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+policySetPath, s.listPolicySets)
	mux.HandleFunc("POST "+policySetPath, s.createPolicySet)
	mux.HandleFunc("GET "+policySetPath+"/{id}", s.getPolicySet)
	mux.HandleFunc("DELETE "+policySetPath+"/{id}", s.deletePolicySet)
	mux.HandleFunc("GET "+policySetPath+"/{id}/authentication", s.listAuthenticationRules)
	mux.HandleFunc("POST "+policySetPath+"/{id}/authentication", s.createAuthenticationRule)
	mux.HandleFunc("DELETE "+policySetPath+"/{id}/authentication/{rule}", s.deleteAuthenticationRule)
	mux.HandleFunc("GET "+policySetPath+"/{id}/authorization", s.listAuthorizationRules)
	mux.HandleFunc("POST "+policySetPath+"/{id}/authorization", s.createAuthorizationRule)
	mux.HandleFunc("DELETE "+policySetPath+"/{id}/authorization/{rule}", s.deleteAuthorizationRule)
}

// Condition is an attribute condition or a block of conditions.
type Condition struct {
	ConditionType   string      `json:"conditionType"`
	IsNegate        bool        `json:"isNegate"`
	DictionaryName  string      `json:"dictionaryName,omitempty"`
	AttributeName   string      `json:"attributeName,omitempty"`
	Operator        string      `json:"operator,omitempty"`
	AttributeValue  string      `json:"attributeValue,omitempty"`
	DictionaryValue string      `json:"dictionaryValue,omitempty"`
	Children        []Condition `json:"children,omitempty"`
}

// PolicySet selects the Device Admin requests its rules handle.
type PolicySet struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Default     bool       `json:"default"`
	IsProxy     bool       `json:"isProxy"`
	Rank        int        `json:"rank"`
	State       string     `json:"state"`
	ServiceName string     `json:"serviceName"`
	Condition   *Condition `json:"condition"`
	HitCounts   int        `json:"hitCounts"`
	Link        *link      `json:"link,omitempty"`
}

// Rule is the common part of authentication and authorization rules.
type Rule struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Default   bool       `json:"default"`
	Rank      int        `json:"rank"`
	State     string     `json:"state"`
	Condition *Condition `json:"condition"`
	HitCounts int        `json:"hitCounts"`
}

// AuthenticationRule picks the identity source for matching requests.
type AuthenticationRule struct {
	Rule               Rule   `json:"rule"`
	IdentitySourceName string `json:"identitySourceName"`
	IfAuthFail         string `json:"ifAuthFail"`
	IfUserNotFound     string `json:"ifUserNotFound"`
	IfProcessFail      string `json:"ifProcessFail"`
	Link               *link  `json:"link,omitempty"`
}

// AuthorizationRule assigns a shell profile and command sets.
type AuthorizationRule struct {
	Rule     Rule     `json:"rule"`
	Profile  string   `json:"profile"`
	Commands []string `json:"commands"`
	Link     *link    `json:"link,omitempty"`
}

type policySet struct {
	PolicySet
	authn []*AuthenticationRule
	authz []*AuthorizationRule
}

// addDefaultRules adds the Default rules ISE creates with a policy set.
func (p *policySet) addDefaultRules(identitySource string) {
	p.authn = []*AuthenticationRule{{
		Rule:               Rule{ID: newID(), Name: "Default", Default: true, State: "enabled"},
		IdentitySourceName: identitySource,
		IfAuthFail:         "REJECT", IfUserNotFound: "REJECT", IfProcessFail: "DROP",
	}}
	p.authz = []*AuthorizationRule{{
		Rule:     Rule{ID: newID(), Name: "Default", Default: true, State: "enabled"},
		Profile:  denyAllShellProfile,
		Commands: []string{denyAllCommands},
	}}
}

// insertRanked inserts item at rank, ahead of the Default entry, which is
// always last, and renumbers the ranks from 0.
func insertRanked[T any](items []*T, item *T, rank int, isDefault func(*T) bool, setRank func(*T, int)) []*T {
	n := len(items)
	if n > 0 && isDefault(items[n-1]) {
		n--
	}
	items = slices.Insert(items, max(0, min(rank, n)), item)
	for i, it := range items {
		setRank(it, i)
	}
	return items
}

// openAPIResponse writes the OpenAPI response envelope.
func openAPIResponse(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, map[string]any{"version": "1.0.0", "response": v})
}

// openAPIError writes an OpenAPI error.
func openAPIError(w http.ResponseWriter, status int, format string, args ...any) {
	writeJSON(w, status, map[string]any{"version": "1.0.0", "code": status, "message": fmt.Sprintf(format, args...)})
}

var states = []string{"enabled", "disabled", "monitor"}

// checkCondition validates a condition the way ISE does when a policy set
// or rule is saved.
func checkCondition(c *Condition) error {
	if c == nil || c.ConditionType == "" {
		return fmt.Errorf("condition is required")
	}
	switch c.ConditionType {
	case "ConditionAttributes":
		if c.DictionaryName == "" || c.AttributeName == "" {
			return fmt.Errorf("condition needs dictionaryName and attributeName")
		}
		if _, ok := operators[c.Operator]; !ok {
			return fmt.Errorf("unknown condition operator %q", c.Operator)
		}
	case "ConditionAndBlock", "ConditionOrBlock":
		if len(c.Children) == 0 {
			return fmt.Errorf("%s needs children", c.ConditionType)
		}
		for i := range c.Children {
			if err := checkCondition(&c.Children[i]); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("conditionType %q isn't supported by the simulator", c.ConditionType)
	}
	return nil
}

func (s *Server) policySet(id string) *policySet {
	i := slices.IndexFunc(s.policySets, func(p *policySet) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return s.policySets[i]
}

func (s *Server) policySetOut(r *http.Request, p *policySet) PolicySet {
	out := p.PolicySet
	out.Link = selfLink(r, policySetPath+"/"+p.ID)
	return out
}

func (s *Server) listPolicySets(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []PolicySet{}
	for _, p := range s.policySets {
		out = append(out, s.policySetOut(r, p))
	}
	openAPIResponse(w, http.StatusOK, out)
}

func (s *Server) getPolicySet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.policySet(r.PathValue("id"))
	if p == nil {
		openAPIError(w, http.StatusNotFound, "policy set %s not found", r.PathValue("id"))
		return
	}
	openAPIResponse(w, http.StatusOK, s.policySetOut(r, p))
}

func (s *Server) createPolicySet(w http.ResponseWriter, r *http.Request) {
	var req PolicySet
	if err := decode(r, &req); err != nil {
		openAPIError(w, http.StatusBadRequest, "%v", err)
		return
	}
	switch {
	case req.Name == "":
		openAPIError(w, http.StatusBadRequest, "name is required")
		return
	case req.Default:
		openAPIError(w, http.StatusBadRequest, "only the Default policy set can be the default")
		return
	case req.IsProxy:
		openAPIError(w, http.StatusBadRequest, "proxy sequences aren't supported by the simulator")
		return
	case req.ServiceName != defaultDeviceAdminService:
		openAPIError(w, http.StatusBadRequest, "serviceName %q is not an allowed protocols service; use %q", req.ServiceName, defaultDeviceAdminService)
		return
	}
	if req.State == "" {
		req.State = "enabled"
	}
	if !slices.Contains(states, req.State) {
		openAPIError(w, http.StatusBadRequest, "state must be one of %v", states)
		return
	}
	if err := checkCondition(req.Condition); err != nil {
		openAPIError(w, http.StatusBadRequest, "%v", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.policySets, func(p *policySet) bool { return p.Name == req.Name }) {
		openAPIError(w, http.StatusBadRequest, "policy set %s already exists", req.Name)
		return
	}
	req.ID, req.Link, req.HitCounts = newID(), nil, 0
	p := &policySet{PolicySet: req}
	p.addDefaultRules(defaultIdentitySource)
	s.policySets = insertRanked(s.policySets, p, req.Rank,
		func(p *policySet) bool { return p.Default }, func(p *policySet, i int) { p.Rank = i })
	openAPIResponse(w, http.StatusCreated, s.policySetOut(r, p))
}

func (s *Server) deletePolicySet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.policySet(r.PathValue("id"))
	switch {
	case p == nil:
		openAPIError(w, http.StatusNotFound, "policy set %s not found", r.PathValue("id"))
		return
	case p.Default:
		openAPIError(w, http.StatusBadRequest, "the Default policy set can't be deleted")
		return
	}
	s.policySets = slices.DeleteFunc(s.policySets, func(o *policySet) bool { return o == p })
	for i, o := range s.policySets {
		o.Rank = i
	}
	openAPIResponse(w, http.StatusOK, map[string]string{"id": p.ID})
}

// withPolicySet runs f with the request's policy set, holding the lock.
func (s *Server) withPolicySet(w http.ResponseWriter, r *http.Request, f func(*policySet)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.policySet(r.PathValue("id"))
	if p == nil {
		openAPIError(w, http.StatusNotFound, "policy set %s not found", r.PathValue("id"))
		return
	}
	f(p)
}

// checkRule validates the common part of a new rule.
func checkRule(rule *Rule, names []string) error {
	switch {
	case rule.Name == "":
		return fmt.Errorf("rule name is required")
	case rule.Default:
		return fmt.Errorf("only the Default rule can be the default")
	case slices.Contains(names, rule.Name):
		return fmt.Errorf("rule %s already exists", rule.Name)
	}
	if rule.State == "" {
		rule.State = "enabled"
	}
	if !slices.Contains(states, rule.State) {
		return fmt.Errorf("state must be one of %v", states)
	}
	rule.ID, rule.HitCounts = newID(), 0
	return checkCondition(rule.Condition)
}

var failActions = []string{"REJECT", "DROP", "CONTINUE"}

func (s *Server) listAuthenticationRules(w http.ResponseWriter, r *http.Request) {
	s.withPolicySet(w, r, func(p *policySet) {
		out := []AuthenticationRule{}
		for _, rule := range p.authn {
			o := *rule
			o.Link = selfLink(r, policySetPath+"/"+p.ID+"/authentication/"+rule.Rule.ID)
			out = append(out, o)
		}
		openAPIResponse(w, http.StatusOK, out)
	})
}

func (s *Server) createAuthenticationRule(w http.ResponseWriter, r *http.Request) {
	var req AuthenticationRule
	if err := decode(r, &req); err != nil {
		openAPIError(w, http.StatusBadRequest, "%v", err)
		return
	}
	s.withPolicySet(w, r, func(p *policySet) {
		var names []string
		for _, rule := range p.authn {
			names = append(names, rule.Rule.Name)
		}
		if err := checkRule(&req.Rule, names); err != nil {
			openAPIError(w, http.StatusBadRequest, "%v", err)
			return
		}
		if req.IdentitySourceName != internalUsersSource && req.IdentitySourceName != defaultIdentitySource {
			openAPIError(w, http.StatusBadRequest, "identity source %q doesn't exist; use %q", req.IdentitySourceName, internalUsersSource)
			return
		}
		for _, action := range []string{req.IfAuthFail, req.IfUserNotFound, req.IfProcessFail} {
			if !slices.Contains(failActions, action) {
				openAPIError(w, http.StatusBadRequest, "failure actions must be one of %v, not %q", failActions, action)
				return
			}
		}
		req.Link = nil
		rule := &req
		p.authn = insertRanked(p.authn, rule, req.Rule.Rank,
			func(r *AuthenticationRule) bool { return r.Rule.Default }, func(r *AuthenticationRule, i int) { r.Rule.Rank = i })
		openAPIResponse(w, http.StatusCreated, rule)
	})
}

func (s *Server) deleteAuthenticationRule(w http.ResponseWriter, r *http.Request) {
	s.withPolicySet(w, r, func(p *policySet) {
		i := slices.IndexFunc(p.authn, func(rule *AuthenticationRule) bool { return rule.Rule.ID == r.PathValue("rule") && !rule.Rule.Default })
		if i < 0 {
			openAPIError(w, http.StatusNotFound, "rule %s not found", r.PathValue("rule"))
			return
		}
		p.authn = slices.Delete(p.authn, i, i+1)
		for i, rule := range p.authn {
			rule.Rule.Rank = i
		}
		openAPIResponse(w, http.StatusOK, map[string]string{"id": r.PathValue("rule")})
	})
}

func (s *Server) listAuthorizationRules(w http.ResponseWriter, r *http.Request) {
	s.withPolicySet(w, r, func(p *policySet) {
		out := []AuthorizationRule{}
		for _, rule := range p.authz {
			o := *rule
			o.Link = selfLink(r, policySetPath+"/"+p.ID+"/authorization/"+rule.Rule.ID)
			out = append(out, o)
		}
		openAPIResponse(w, http.StatusOK, out)
	})
}

func (s *Server) createAuthorizationRule(w http.ResponseWriter, r *http.Request) {
	var req AuthorizationRule
	if err := decode(r, &req); err != nil {
		openAPIError(w, http.StatusBadRequest, "%v", err)
		return
	}
	s.withPolicySet(w, r, func(p *policySet) {
		var names []string
		for _, rule := range p.authz {
			names = append(names, rule.Rule.Name)
		}
		if err := checkRule(&req.Rule, names); err != nil {
			openAPIError(w, http.StatusBadRequest, "%v", err)
			return
		}
		if !slices.ContainsFunc(s.shellProfiles, func(sp *ShellProfile) bool { return sp.Name == req.Profile }) {
			openAPIError(w, http.StatusBadRequest, "shell profile %q doesn't exist", req.Profile)
			return
		}
		for _, name := range req.Commands {
			if !slices.ContainsFunc(s.commandSets, func(c *CommandSet) bool { return c.Name == name }) {
				openAPIError(w, http.StatusBadRequest, "command set %q doesn't exist", name)
				return
			}
		}
		if req.Commands == nil {
			req.Commands = []string{}
		}
		req.Link = nil
		rule := &req
		p.authz = insertRanked(p.authz, rule, req.Rule.Rank,
			func(r *AuthorizationRule) bool { return r.Rule.Default }, func(r *AuthorizationRule, i int) { r.Rule.Rank = i })
		openAPIResponse(w, http.StatusCreated, rule)
	})
}

func (s *Server) deleteAuthorizationRule(w http.ResponseWriter, r *http.Request) {
	s.withPolicySet(w, r, func(p *policySet) {
		i := slices.IndexFunc(p.authz, func(rule *AuthorizationRule) bool { return rule.Rule.ID == r.PathValue("rule") && !rule.Rule.Default })
		if i < 0 {
			openAPIError(w, http.StatusNotFound, "rule %s not found", r.PathValue("rule"))
			return
		}
		p.authz = slices.Delete(p.authz, i, i+1)
		for i, rule := range p.authz {
			rule.Rule.Rank = i
		}
		openAPIResponse(w, http.StatusOK, map[string]string{"id": r.PathValue("rule")})
	})
}
