package ise

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newCert(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

// testISE serves an ISE that trusts a test CA and has admin "teleport".
func testISE(t *testing.T) (*Server, *httptest.Server, func(cn string) *http.Client) {
	t.Helper()
	ca, caKey := newCert(t, "integration CA", nil, nil, true)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o644)
	s := New(Config{ClientCAFile: caFile, AdminUsers: []string{"teleport"}, Devices: []Device{{
		Name: "sw1", Profile: "Cisco", Groups: []string{"Location#All Locations#HQ"}, Address: func() string { return "10.0.0.7" },
	}}})
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := func(cn string) *http.Client {
		cert, key := newCert(t, cn, ca, caKey, false)
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}
		return &http.Client{Transport: tr}
	}
	return s, srv, client
}

func call(t *testing.T, c *http.Client, method, url string, body any, out any) int {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, r)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestClientCertificates(t *testing.T) {
	_, srv, client := testISE(t)
	if code := call(t, client("teleport"), "GET", srv.URL+networkDevicePath, nil, nil); code != 200 {
		t.Errorf("admin: HTTP %d, want 200", code)
	}
	if code := call(t, client("someone"), "GET", srv.URL+networkDevicePath, nil, nil); code != 401 {
		t.Errorf("non-admin: HTTP %d, want 401", code)
	}
	noCert := &http.Client{Transport: srv.Client().Transport.(*http.Transport).Clone()}
	if code := call(t, noCert, "GET", srv.URL+networkDevicePath, nil, nil); code != 401 {
		t.Errorf("no certificate: HTTP %d, want 401", code)
	}
}

func TestNetworkDevices(t *testing.T) {
	_, srv, client := testISE(t)
	c := client("teleport")
	var list struct {
		SearchResult struct {
			Total     int       `json:"total"`
			Resources []summary `json:"resources"`
			NextPage  *link     `json:"nextPage"`
		}
	}
	call(t, c, "GET", srv.URL+networkDevicePath+"?size=100&page=1", nil, &list)
	if list.SearchResult.Total != 1 || list.SearchResult.NextPage != nil {
		t.Fatalf("list = %+v", list)
	}
	var got struct{ NetworkDevice NetworkDevice }
	call(t, c, "GET", srv.URL+networkDevicePath+"/"+list.SearchResult.Resources[0].ID, nil, &got)
	if ip := got.NetworkDevice.IPList; len(ip) != 1 || ip[0].IPAddress != "10.0.0.7" || ip[0].Mask != 32 {
		t.Errorf("IP list = %+v", ip)
	}
	for i := range 3 {
		dev := NetworkDevice{Name: "extra" + string(rune('a'+i)), IPList: []NetworkDeviceIP{{IPAddress: "10.0.1.1", Mask: 32}}}
		if code := call(t, c, "POST", srv.URL+networkDevicePath, map[string]any{"NetworkDevice": dev}, nil); code != 201 {
			t.Fatalf("create: HTTP %d", code)
		}
	}
	call(t, c, "GET", srv.URL+networkDevicePath+"?size=3&page=1", nil, &list)
	if len(list.SearchResult.Resources) != 3 || list.SearchResult.NextPage == nil {
		t.Errorf("page 1 = %+v", list.SearchResult)
	}
	list.SearchResult.NextPage = nil
	call(t, c, "GET", srv.URL+networkDevicePath+"?size=3&page=2", nil, &list)
	if len(list.SearchResult.Resources) != 1 || list.SearchResult.NextPage != nil {
		t.Errorf("page 2 = %+v", list.SearchResult)
	}
}

// provision creates the objects Teleport's iseaccess package creates.
func provision(t *testing.T, srv *httptest.Server, c *http.Client) string {
	t.Helper()
	must := func(code int) {
		t.Helper()
		if code != 201 {
			t.Fatalf("HTTP %d", code)
		}
	}
	must(call(t, c, "POST", srv.URL+identityGroupPath, map[string]any{"IdentityGroup": map[string]any{"name": "teleport_provisioning", "parent": userIdentityGroupParent}}, nil))
	must(call(t, c, "POST", srv.URL+shellProfilePath, map[string]any{"TacacsProfile": ShellProfile{Name: "shell", SessionAttributes: SessionAttributes{List: []SessionAttribute{{Type: "MANDATORY", Name: "priv-lvl", Value: "15"}}}}}, nil))
	must(call(t, c, "POST", srv.URL+commandSetPath, map[string]any{"TacacsCommandSets": CommandSet{Name: "commands", PermitUnmatched: true, Commands: Commands{List: []Command{{Grant: "DENY_ALWAYS", Command: "reload"}}}}}, nil))
	user := Condition{ConditionType: "ConditionAttributes", DictionaryName: "Network Access", AttributeName: "UserName", Operator: "startsWith", AttributeValue: "teleport_"}
	var ps struct{ Response PolicySet }
	must(call(t, c, "POST", srv.URL+policySetPath, PolicySet{Name: "policy", State: "enabled", ServiceName: defaultDeviceAdminService, Condition: &Condition{
		ConditionType: "ConditionAndBlock", Children: []Condition{
			{ConditionType: "ConditionAttributes", DictionaryName: "Network Access", AttributeName: "Protocol", Operator: "equals", AttributeValue: "TACACS+"}, user,
		}}}, &ps))
	if ps.Response.Rank != 0 {
		t.Errorf("policy set rank %d, want 0", ps.Response.Rank)
	}
	base := srv.URL + policySetPath + "/" + ps.Response.ID
	must(call(t, c, "POST", base+"/authentication", AuthenticationRule{Rule: Rule{Name: "authn", State: "enabled", Condition: &user},
		IdentitySourceName: internalUsersSource, IfAuthFail: "REJECT", IfUserNotFound: "REJECT", IfProcessFail: "DROP"}, nil))
	must(call(t, c, "POST", base+"/authorization", AuthorizationRule{Rule: Rule{Name: "authz", State: "enabled", Condition: &Condition{
		ConditionType: "ConditionAttributes", DictionaryName: "IdentityGroup", AttributeName: "Name", Operator: "equals", AttributeValue: "User Identity Groups:teleport_provisioning"}},
		Profile: "shell", Commands: []string{"commands"}}, nil))
	var group struct{ IdentityGroup IdentityGroup }
	call(t, c, "GET", srv.URL+identityGroupPath+"/name/teleport_provisioning", nil, &group)
	return group.IdentityGroup.ID
}

func TestDeviceAdminLogin(t *testing.T) {
	s, srv, client := testISE(t)
	c := client("teleport")
	groupID := provision(t, srv, c)

	createUser := func(name, expiry string) int {
		return call(t, c, "POST", srv.URL+internalUserPath, map[string]any{"InternalUser": map[string]any{
			"name": name, "password": "Secret-Pw1", "enabled": true, "identityGroups": groupID,
			"expiryDateEnabled": true, "expiryDate": expiry,
		}}, nil)
	}
	tomorrow := time.Now().AddDate(0, 0, 1).Format(time.DateOnly)
	if code := createUser("teleport_abc", tomorrow); code != 201 {
		t.Fatalf("create user: HTTP %d", code)
	}
	if code := call(t, c, "POST", srv.URL+internalUserPath, map[string]any{"InternalUser": map[string]any{"name": "weak", "password": "password"}}, nil); code != 400 {
		t.Errorf("weak password: HTTP %d, want 400", code)
	}

	login, err := s.DeviceAdminLogin("sw1", "teleport_abc", "Secret-Pw1")
	if err != nil {
		t.Fatal(err)
	}
	if login.Privilege != 15 || login.ShellProfile != "shell" {
		t.Errorf("login = %+v", login)
	}
	if !s.AuthorizeCommand(login, "configure terminal") || s.AuthorizeCommand(login, "reload in 5") {
		t.Error("command authorization: want configure permitted and reload denied")
	}
	if _, err := s.DeviceAdminLogin("sw1", "teleport_abc", "wrong"); err == nil {
		t.Error("wrong password logged in")
	}

	// Users outside the provisioning policy fall to the Default policy set,
	// which denies them.
	createUser2 := call(t, c, "POST", srv.URL+internalUserPath, map[string]any{"InternalUser": map[string]any{"name": "alice", "password": "Secret-Pw1", "enabled": true, "identityGroups": groupID}}, nil)
	if createUser2 != 201 {
		t.Fatalf("create alice: HTTP %d", createUser2)
	}
	if _, err := s.DeviceAdminLogin("sw1", "alice", "Secret-Pw1"); err == nil || !strings.Contains(err.Error(), denyAllShellProfile) {
		t.Errorf("alice: err = %v, want the Default policy's %s", err, denyAllShellProfile)
	}

	// An expired user can't log in.
	if code := createUser("teleport_old", time.Now().Format(time.DateOnly)); code != 201 {
		t.Fatalf("create expired user: HTTP %d", code)
	}
	if _, err := s.DeviceAdminLogin("sw1", "teleport_old", "Secret-Pw1"); err == nil {
		t.Error("expired user logged in")
	}

	// Deleting the user ends its logins.
	if code := call(t, c, "DELETE", srv.URL+internalUserPath+"/name/teleport_abc", nil, nil); code != 204 {
		t.Fatalf("delete: HTTP %d", code)
	}
	if _, err := s.DeviceAdminLogin("sw1", "teleport_abc", "Secret-Pw1"); err == nil {
		t.Error("deleted user logged in")
	}
}
