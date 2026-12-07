// Package ise simulates the parts of Cisco Identity Services Engine that
// Teleport's Cisco ISE discovery uses:
//
//   - the ERS API (/ers/config/...): network devices, user identity groups,
//     internal users, TACACS+ shell profiles and command sets;
//   - the Device Admin OpenAPI (/api/v1/policy/device-admin/...): policy
//     sets and their authentication and authorization rules;
//   - TACACS+ device administration: a simulated switch calls
//     [Server.DeviceAdminLogin] for each password login, and ISE evaluates
//     its policy sets as the real one would;
//   - Trusted Certificates: the status page imports the CAs trusted for API
//     client certificates, such as Teleport's integration CA.
//
// Like ISE with certificate-based API authentication, every API request must
// present a client certificate. Its Common Name is the ISE admin user, which
// must be an ERS admin.
//
// State is in memory: a restart returns to the seeded network devices and
// ISE's default objects.
package ise

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config configures a [Server].
type Config struct {
	// ClientCAFile is a PEM file of the CAs trusted for API client
	// certificates, such as Teleport's Cisco ISE integration CA
	// (tctl auth export --type=cisco-ise --integration=NAME). It's read for
	// each request, so it can be written after the server starts. If empty,
	// any client certificate is accepted.
	ClientCAFile string
	// AdminUsers are the ERS admins: the client certificate Common Names
	// that may call the API. If empty, any Common Name is accepted.
	AdminUsers []string
	// Devices are the network devices ISE starts with.
	Devices []Device
}

// Device is a network device to seed.
type Device struct {
	Name, Description string
	// Profile is the network device profile, e.g. "Cisco".
	Profile string
	// Groups are the network device group paths, e.g.
	// "Location#All Locations#HQ".
	Groups []string
	// Address returns the device's IPv4 address each time ISE reports it,
	// so it can follow a container's address.
	Address func() string
}

// Server is a simulated ISE.
type Server struct {
	cfg Config

	// certMu serializes changes to the trusted certificates file.
	certMu sync.Mutex

	mu            sync.Mutex
	devices       []*networkDevice
	groups        []*IdentityGroup
	users         []*internalUser
	shellProfiles []*ShellProfile
	commandSets   []*CommandSet
	policySets    []*policySet
}

// New returns an ISE with ISE's default objects and cfg's devices.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg}
	for _, d := range cfg.Devices {
		s.devices = append(s.devices, &networkDevice{
			NetworkDevice: NetworkDevice{
				ID:          newID(),
				Name:        d.Name,
				Description: d.Description,
				ProfileName: d.Profile,
				Groups:      slices.Clone(d.Groups),
				CoAPort:     1700,
				TACACS:      &tacacsSettings{SharedSecret: "simulator", ConnectModeOptions: "ON_LEGACY"},
			},
			address: d.Address,
		})
	}
	for _, name := range []string{"Employee", "GuestType_Contractor (default)", "GuestType_Daily (default)", "GuestType_Weekly (default)", "OWN_ACCOUNTS (default)", "GROUP_ACCOUNTS (default)", "ALL_ACCOUNTS (default)"} {
		s.groups = append(s.groups, &IdentityGroup{ID: newID(), Name: name, Description: "Default " + name + " User Group", Parent: userIdentityGroupParent})
	}
	s.shellProfiles = []*ShellProfile{
		{ID: newID(), Name: defaultShellProfile, Description: "Default Shell Profile", SessionAttributes: SessionAttributes{List: []SessionAttribute{{Type: "MANDATORY", Name: "priv-lvl", Value: "1"}}}},
		{ID: newID(), Name: denyAllShellProfile, Description: "Deny All Shell Profile", SessionAttributes: SessionAttributes{List: []SessionAttribute{}}},
	}
	s.commandSets = []*CommandSet{
		{ID: newID(), Name: denyAllCommands, Description: "Deny all commands", Commands: Commands{List: []Command{}}},
	}
	def := &policySet{PolicySet: PolicySet{
		ID: newID(), Name: "Default", Description: "Tacacs Default policy set",
		Default: true, State: "enabled", ServiceName: defaultDeviceAdminService,
	}}
	def.addDefaultRules(defaultIdentitySource)
	s.policySets = []*policySet{def}
	return s
}

const (
	userIdentityGroupParent   = "NAC Group:NAC:IdentityGroups:User Identity Groups"
	defaultDeviceAdminService = "Default Device Admin"
	defaultShellProfile       = "Default Shell Profile"
	denyAllShellProfile       = "Deny All Shell Profile"
	denyAllCommands           = "DenyAllCommands"
	internalUsersSource       = "Internal Users"
	defaultIdentitySource     = "All_User_ID_Stores"
)

// Handler serves the ERS and Device Admin APIs. It must be served over TLS
// with client certificates requested (see [Server.TLSClientAuth]).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.ersRoutes(mux)
	s.policyRoutes(mux)
	s.certRoutes(mux)
	mux.HandleFunc("GET /{$}", s.home)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/admin/") {
			// The status page and its forms are for browsers, which have
			// no admin certificate.
			mux.ServeHTTP(w, r)
			return
		}
		admin, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		log.Printf("ise: %s %s by admin %q", r.Method, r.URL.RequestURI(), admin)
		mux.ServeHTTP(w, r)
	})
}

// sslCertificateErrorPage is the page ISE returns, before the request
// reaches ERS, for a client certificate that isn't valid now.
const sslCertificateErrorPage = `<html><head><title>Error</title></head><body><h1>The SSL certificate error</h1><p>The client certificate is not valid at this time.</p></body></html>`

// authenticate checks the request's client certificate the way ISE's
// certificate-based API authentication does.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		log.Printf("ise: %s %s rejected: no client certificate", r.Method, r.URL.Path)
		ersError(w, r, http.StatusUnauthorized, "Unauthorized: a client certificate is required")
		return "", false
	}
	leaf := r.TLS.PeerCertificates[0]
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		log.Printf("ise: %s %s rejected: client certificate %q is valid %s to %s", r.Method, r.URL.Path, leaf.Subject.CommonName, leaf.NotBefore, leaf.NotAfter)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, sslCertificateErrorPage)
		return "", false
	}
	if s.cfg.ClientCAFile != "" {
		roots, err := loadPool(s.cfg.ClientCAFile)
		if err == nil {
			intermediates := x509.NewCertPool()
			for _, c := range r.TLS.PeerCertificates[1:] {
				intermediates.AddCert(c)
			}
			_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		}
		if err != nil {
			log.Printf("ise: %s %s rejected: client certificate %q isn't trusted: %v", r.Method, r.URL.Path, leaf.Subject.CommonName, err)
			ersError(w, r, http.StatusUnauthorized, "Unauthorized: the client certificate isn't issued by a trusted CA")
			return "", false
		}
	}
	admin := leaf.Subject.CommonName
	if len(s.cfg.AdminUsers) > 0 && !slices.Contains(s.cfg.AdminUsers, admin) {
		log.Printf("ise: %s %s rejected: %q isn't an ERS admin (admins: %s)", r.Method, r.URL.Path, admin, strings.Join(s.cfg.AdminUsers, ", "))
		ersError(w, r, http.StatusUnauthorized, "Unauthorized: %s is not an ERS admin", admin)
		return "", false
	}
	return admin, true
}

func loadPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s contains no certificates", path)
	}
	return pool, nil
}

// newID returns a random ID in ISE's UUID format.
func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// link is the self link ISE adds to every resource.
type link struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
	Type string `json:"type"`
}

func selfLink(r *http.Request, path string) *link {
	return &link{Rel: "self", Href: "https://" + r.Host + path, Type: "application/json"}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json;charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// decode reads a JSON request body into v.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON request body: %v", err)
	}
	return nil
}
