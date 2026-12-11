package ise

// The External RESTful Services (ERS) API: /ers/config/<resource>.

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	networkDevicePath = "/ers/config/networkdevice"
	identityGroupPath = "/ers/config/identitygroup"
	internalUserPath  = "/ers/config/internaluser"
	shellProfilePath  = "/ers/config/tacacsprofile"
	commandSetPath    = "/ers/config/tacacscommandsets"
)

func (s *Server) ersRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+networkDevicePath, s.listNetworkDevices)
	mux.HandleFunc("GET "+networkDevicePath+"/name/{name}", s.getNetworkDevice)
	mux.HandleFunc("GET "+networkDevicePath+"/{id}", s.getNetworkDevice)
	mux.HandleFunc("POST "+networkDevicePath, s.createNetworkDevice)
	mux.HandleFunc("DELETE "+networkDevicePath+"/{id}", s.deleteNetworkDevice)

	mux.HandleFunc("GET "+identityGroupPath, s.listIdentityGroups)
	mux.HandleFunc("GET "+identityGroupPath+"/name/{name}", s.getIdentityGroup)
	mux.HandleFunc("GET "+identityGroupPath+"/{id}", s.getIdentityGroup)
	mux.HandleFunc("POST "+identityGroupPath, s.createIdentityGroup)
	mux.HandleFunc("DELETE "+identityGroupPath+"/{id}", s.deleteIdentityGroup)

	mux.HandleFunc("GET "+internalUserPath, s.listInternalUsers)
	mux.HandleFunc("GET "+internalUserPath+"/name/{name}", s.getInternalUser)
	mux.HandleFunc("GET "+internalUserPath+"/{id}", s.getInternalUser)
	mux.HandleFunc("POST "+internalUserPath, s.createInternalUser)
	mux.HandleFunc("DELETE "+internalUserPath+"/name/{name}", s.deleteInternalUser)
	mux.HandleFunc("DELETE "+internalUserPath+"/{id}", s.deleteInternalUser)

	mux.HandleFunc("GET "+shellProfilePath, s.listShellProfiles)
	mux.HandleFunc("GET "+shellProfilePath+"/name/{name}", s.getShellProfile)
	mux.HandleFunc("GET "+shellProfilePath+"/{id}", s.getShellProfile)
	mux.HandleFunc("POST "+shellProfilePath, s.createShellProfile)
	mux.HandleFunc("DELETE "+shellProfilePath+"/{id}", s.deleteShellProfile)

	mux.HandleFunc("GET "+commandSetPath, s.listCommandSets)
	mux.HandleFunc("GET "+commandSetPath+"/name/{name}", s.getCommandSet)
	mux.HandleFunc("GET "+commandSetPath+"/{id}", s.getCommandSet)
	mux.HandleFunc("POST "+commandSetPath, s.createCommandSet)
	mux.HandleFunc("DELETE "+commandSetPath+"/{id}", s.deleteCommandSet)
}

// ersError writes an ERS error response.
func ersError(w http.ResponseWriter, r *http.Request, status int, format string, args ...any) {
	resource := strings.TrimPrefix(r.URL.Path, "/ers/config/")
	resource, _, _ = strings.Cut(resource, "/")
	code := map[int]string{
		http.StatusBadRequest:   "Validation exception",
		http.StatusUnauthorized: "Unauthorized",
		http.StatusNotFound:     "Resource not found exception",
		http.StatusConflict:     "Resource already exists exception",
	}[status]
	type message struct {
		Title string `json:"title"`
		Type  string `json:"type"`
		Code  string `json:"code"`
	}
	writeJSON(w, status, map[string]any{"ERSResponse": map[string]any{
		"operation": r.Method + "-" + resource,
		"messages":  []message{{Title: fmt.Sprintf(format, args...), Type: "ERROR", Code: code}},
		"link":      link{Rel: "related", Href: "https://" + r.Host + r.URL.Path, Type: "application/json"},
	}})
}

// created answers a create request the way ERS does: 201 with the new
// resource's URL and no body.
func created(w http.ResponseWriter, r *http.Request, path, id string) {
	w.Header().Set("Location", "https://"+r.Host+path+"/"+id)
	w.WriteHeader(http.StatusCreated)
}

// summary is a resource in an ERS search result.
type summary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Link        *link  `json:"link"`
}

// writeSearchResult writes one page of an ERS list: ?page= (from 1) and
// ?size= (1 to 100, default 20).
func writeSearchResult(w http.ResponseWriter, r *http.Request, path string, all []summary) {
	page, size := 1, 20
	var err error
	if v := r.URL.Query().Get("page"); v != "" {
		if page, err = strconv.Atoi(v); err != nil || page < 1 {
			ersError(w, r, http.StatusBadRequest, "page must be a positive number")
			return
		}
	}
	if v := r.URL.Query().Get("size"); v != "" {
		if size, err = strconv.Atoi(v); err != nil || size < 1 || size > 100 {
			ersError(w, r, http.StatusBadRequest, "size must be between 1 and 100")
			return
		}
	}
	for i := range all {
		all[i].Link = selfLink(r, path+"/"+all[i].ID)
	}
	start, end := min((page-1)*size, len(all)), min(page*size, len(all))
	result := map[string]any{"total": len(all), "resources": all[start:end]}
	pageLink := func(rel string, p int) link {
		return link{Rel: rel, Href: fmt.Sprintf("https://%s%s?size=%d&page=%d", r.Host, path, size, p), Type: "application/json"}
	}
	if end < len(all) {
		result["nextPage"] = pageLink("next", page+1)
	}
	if page > 1 {
		result["previousPage"] = pageLink("previous", page-1)
	}
	writeJSON(w, http.StatusOK, map[string]any{"SearchResult": result})
}

// find returns the item with the request's {id} or {name}.
func find[T any](r *http.Request, items []*T, id, name func(*T) string) (*T, int) {
	want, key := r.PathValue("id"), id
	if n := r.PathValue("name"); n != "" {
		want, key = n, name
	}
	i := slices.IndexFunc(items, func(t *T) bool { return key(t) == want })
	if i < 0 {
		return nil, -1
	}
	return items[i], i
}

// Network devices.

// NetworkDevice is an ERS network device.
type NetworkDevice struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	TACACS      *tacacsSettings   `json:"tacacsSettings,omitempty"`
	ProfileName string            `json:"profileName"`
	CoAPort     int               `json:"coaPort"`
	Link        *link             `json:"link,omitempty"`
	IPList      []NetworkDeviceIP `json:"NetworkDeviceIPList"`
	Groups      []string          `json:"NetworkDeviceGroupList"`
}

// NetworkDeviceIP is an address, or a subnet of devices, in a network
// device's IP list.
type NetworkDeviceIP struct {
	IPAddress string `json:"ipaddress"`
	Mask      int    `json:"mask"`
}

type tacacsSettings struct {
	SharedSecret       string `json:"sharedSecret"`
	ConnectModeOptions string `json:"connectModeOptions"`
}

type networkDevice struct {
	NetworkDevice
	address func() string // nil: IPList is static
}

// current returns the device as ISE reports it now.
func (d *networkDevice) current() NetworkDevice {
	nd := d.NetworkDevice
	nd.IPList = slices.Clone(nd.IPList)
	if d.address != nil {
		nd.IPList = []NetworkDeviceIP{{IPAddress: d.address(), Mask: 32}}
	}
	return nd
}

func deviceID(d *networkDevice) string   { return d.ID }
func deviceName(d *networkDevice) string { return d.Name }

func (s *Server) listNetworkDevices(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []summary
	for _, d := range s.devices {
		all = append(all, summary{ID: d.ID, Name: d.Name, Description: d.Description})
	}
	s.mu.Unlock()
	writeSearchResult(w, r, networkDevicePath, all)
}

func (s *Server) getNetworkDevice(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	d, _ := find(r, s.devices, deviceID, deviceName)
	s.mu.Unlock()
	if d == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	nd := d.current()
	nd.Link = selfLink(r, networkDevicePath+"/"+nd.ID)
	writeJSON(w, http.StatusOK, map[string]any{"NetworkDevice": nd})
}

func (s *Server) createNetworkDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NetworkDevice NetworkDevice `json:"NetworkDevice"`
	}
	if err := decode(r, &req); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	nd := req.NetworkDevice
	if nd.Name == "" {
		ersError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if len(nd.IPList) == 0 {
		ersError(w, r, http.StatusBadRequest, "NetworkDeviceIPList is required")
		return
	}
	for _, ip := range nd.IPList {
		addr := net.ParseIP(ip.IPAddress)
		if addr == nil || ip.Mask < 0 || (addr.To4() != nil && ip.Mask > 32) || ip.Mask > 128 {
			ersError(w, r, http.StatusBadRequest, "invalid IP address %s/%d", ip.IPAddress, ip.Mask)
			return
		}
	}
	if nd.ProfileName == "" {
		nd.ProfileName = "Cisco"
	}
	if len(nd.Groups) == 0 {
		nd.Groups = []string{"Location#All Locations", "Device Type#All Device Types", "IPSEC#Is IPSEC Device#No"}
	}
	nd.ID, nd.Link = newID(), nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.devices, func(d *networkDevice) bool { return d.Name == nd.Name }) {
		ersError(w, r, http.StatusBadRequest, "Network Device with name %s already exists", nd.Name)
		return
	}
	s.devices = append(s.devices, &networkDevice{NetworkDevice: nd})
	created(w, r, networkDevicePath, nd.ID)
}

func (s *Server) deleteNetworkDevice(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, i := find(r, s.devices, deviceID, deviceName)
	if i < 0 {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	s.devices = slices.Delete(s.devices, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// Identity groups.

// IdentityGroup is a user identity group.
type IdentityGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Parent      string `json:"parent"`
	Link        *link  `json:"link,omitempty"`
}

func groupID(g *IdentityGroup) string   { return g.ID }
func groupName(g *IdentityGroup) string { return g.Name }

func (s *Server) listIdentityGroups(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []summary
	for _, g := range s.groups {
		all = append(all, summary{ID: g.ID, Name: g.Name, Description: g.Description})
	}
	s.mu.Unlock()
	writeSearchResult(w, r, identityGroupPath, all)
}

func (s *Server) getIdentityGroup(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	g, _ := find(r, s.groups, groupID, groupName)
	s.mu.Unlock()
	if g == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	out := *g
	out.Link = selfLink(r, identityGroupPath+"/"+g.ID)
	writeJSON(w, http.StatusOK, map[string]any{"IdentityGroup": out})
}

func (s *Server) createIdentityGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IdentityGroup IdentityGroup `json:"IdentityGroup"`
	}
	if err := decode(r, &req); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	g := req.IdentityGroup
	if g.Name == "" {
		ersError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if g.Parent == "" {
		g.Parent = userIdentityGroupParent
	}
	if g.Parent != userIdentityGroupParent {
		ersError(w, r, http.StatusBadRequest, "parent %q is not a user identity group", g.Parent)
		return
	}
	g.ID, g.Link = newID(), nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.groups, func(o *IdentityGroup) bool { return strings.EqualFold(o.Name, g.Name) }) {
		ersError(w, r, http.StatusBadRequest, "Identity Group with name %s already exists", g.Name)
		return
	}
	s.groups = append(s.groups, &g)
	created(w, r, identityGroupPath, g.ID)
}

func (s *Server) deleteIdentityGroup(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, i := find(r, s.groups, groupID, groupName)
	if g == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	if slices.ContainsFunc(s.users, func(u *internalUser) bool { return slices.Contains(u.groupIDs(), g.ID) }) {
		ersError(w, r, http.StatusBadRequest, "Identity Group %s has users", g.Name)
		return
	}
	s.groups = slices.Delete(s.groups, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// Internal users.

type internalUser struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Enabled           bool   `json:"enabled"`
	Password          string `json:"password"`
	ChangePassword    bool   `json:"changePassword"`
	IdentityGroups    string `json:"identityGroups"` // comma-separated group IDs
	ExpiryDateEnabled bool   `json:"expiryDateEnabled"`
	ExpiryDate        string `json:"expiryDate,omitempty"` // YYYY-MM-DD
	PasswordIDStore   string `json:"passwordIDStore"`
	Link              *link  `json:"link,omitempty"`
}

func userID(u *internalUser) string   { return u.ID }
func userName(u *internalUser) string { return u.Name }

func (u *internalUser) groupIDs() []string {
	var ids []string
	for id := range strings.SplitSeq(u.IdentityGroups, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// expired reports whether ISE has disabled the user for its expiry date:
// the user can't log in from that date.
func (u *internalUser) expired(now time.Time) bool {
	if !u.ExpiryDateEnabled {
		return false
	}
	expiry, err := time.ParseInLocation(time.DateOnly, u.ExpiryDate, time.Local)
	return err != nil || !now.Before(expiry)
}

func (s *Server) listInternalUsers(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []summary
	for _, u := range s.users {
		all = append(all, summary{ID: u.ID, Name: u.Name, Description: u.Description})
	}
	s.mu.Unlock()
	writeSearchResult(w, r, internalUserPath, all)
}

func (s *Server) getInternalUser(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	u, _ := find(r, s.users, userID, userName)
	s.mu.Unlock()
	if u == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	out := *u
	out.Password = "*******"
	out.Link = selfLink(r, internalUserPath+"/"+u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"InternalUser": out})
}

func (s *Server) createInternalUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InternalUser internalUser `json:"InternalUser"`
	}
	if err := decode(r, &req); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	u := req.InternalUser
	if u.Name == "" {
		ersError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if err := checkPassword(u.Name, u.Password); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	if u.ExpiryDateEnabled {
		if _, err := time.Parse(time.DateOnly, u.ExpiryDate); err != nil {
			ersError(w, r, http.StatusBadRequest, "expiryDate must be in the format YYYY-MM-DD")
			return
		}
	}
	u.ID, u.Link, u.PasswordIDStore = newID(), nil, internalUsersSource
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range u.groupIDs() {
		if !slices.ContainsFunc(s.groups, func(g *IdentityGroup) bool { return g.ID == id }) {
			ersError(w, r, http.StatusBadRequest, "identity group %s does not exist", id)
			return
		}
	}
	if slices.ContainsFunc(s.users, func(o *internalUser) bool { return o.Name == u.Name }) {
		ersError(w, r, http.StatusBadRequest, "Internal User with name %s already exists", u.Name)
		return
	}
	s.users = append(s.users, &u)
	created(w, r, internalUserPath, u.ID)
}

// checkPassword applies ISE's default password policy for internal users.
func checkPassword(user, password string) error {
	switch {
	case len(password) < 4 || len(password) > 127:
		return fmt.Errorf("password must be 4 to 127 characters")
	case strings.Contains(strings.ToLower(password), strings.ToLower(user)):
		return fmt.Errorf("password must not contain the username")
	case !strings.ContainsFunc(password, unicode.IsLower):
		return fmt.Errorf("password must contain a lowercase letter")
	case !strings.ContainsFunc(password, unicode.IsUpper):
		return fmt.Errorf("password must contain an uppercase letter")
	case !strings.ContainsFunc(password, unicode.IsDigit):
		return fmt.Errorf("password must contain a digit")
	}
	return nil
}

func (s *Server) deleteInternalUser(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, i := find(r, s.users, userID, userName)
	if i < 0 {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	s.users = slices.Delete(s.users, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// TACACS+ shell profiles.

// ShellProfile is a TACACS+ shell profile.
type ShellProfile struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Description       string            `json:"description"`
	SessionAttributes SessionAttributes `json:"sessionAttributes"`
	Link              *link             `json:"link,omitempty"`
}

// SessionAttributes are the attributes a shell profile returns.
type SessionAttributes struct {
	List []SessionAttribute `json:"sessionAttributeList"`
}

// SessionAttribute is a TACACS+ attribute, e.g. MANDATORY priv-lvl=15.
type SessionAttribute struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

func profileID(p *ShellProfile) string   { return p.ID }
func profileName(p *ShellProfile) string { return p.Name }

// privilege returns the profile's priv-lvl, or 1 if it doesn't set one.
func (p *ShellProfile) privilege() int {
	for _, a := range p.SessionAttributes.List {
		if a.Name == "priv-lvl" {
			if n, err := strconv.Atoi(a.Value); err == nil {
				return n
			}
		}
	}
	return 1
}

func (s *Server) listShellProfiles(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []summary
	for _, p := range s.shellProfiles {
		all = append(all, summary{ID: p.ID, Name: p.Name, Description: p.Description})
	}
	s.mu.Unlock()
	writeSearchResult(w, r, shellProfilePath, all)
}

func (s *Server) getShellProfile(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	p, _ := find(r, s.shellProfiles, profileID, profileName)
	s.mu.Unlock()
	if p == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	out := *p
	out.Link = selfLink(r, shellProfilePath+"/"+p.ID)
	writeJSON(w, http.StatusOK, map[string]any{"TacacsProfile": out})
}

func (s *Server) createShellProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TacacsProfile ShellProfile `json:"TacacsProfile"`
	}
	if err := decode(r, &req); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	p := req.TacacsProfile
	if p.Name == "" {
		ersError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	for _, a := range p.SessionAttributes.List {
		if a.Type != "MANDATORY" && a.Type != "OPTIONAL" {
			ersError(w, r, http.StatusBadRequest, "attribute type must be MANDATORY or OPTIONAL, not %q", a.Type)
			return
		}
		if n, err := strconv.Atoi(a.Value); a.Name == "priv-lvl" && (err != nil || n < 0 || n > 15) {
			ersError(w, r, http.StatusBadRequest, "priv-lvl must be 0 to 15")
			return
		}
	}
	if p.SessionAttributes.List == nil {
		p.SessionAttributes.List = []SessionAttribute{}
	}
	p.ID, p.Link = newID(), nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.shellProfiles, func(o *ShellProfile) bool { return o.Name == p.Name }) {
		ersError(w, r, http.StatusBadRequest, "TACACS Profile with name %s already exists", p.Name)
		return
	}
	s.shellProfiles = append(s.shellProfiles, &p)
	created(w, r, shellProfilePath, p.ID)
}

func (s *Server) deleteShellProfile(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, i := find(r, s.shellProfiles, profileID, profileName)
	if i < 0 {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	s.shellProfiles = slices.Delete(s.shellProfiles, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// TACACS+ command sets.

// CommandSet lists the commands a TACACS+ session may run.
type CommandSet struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	PermitUnmatched bool     `json:"permitUnmatched"`
	Commands        Commands `json:"commands"`
	Link            *link    `json:"link,omitempty"`
}

// Commands are a command set's entries.
type Commands struct {
	List []Command `json:"commandList"`
}

// Command permits or denies a command: grant is PERMIT, DENY or
// DENY_ALWAYS.
type Command struct {
	Grant     string `json:"grant"`
	Command   string `json:"command"`
	Arguments string `json:"arguments"`
}

func commandSetID(c *CommandSet) string   { return c.ID }
func commandSetName(c *CommandSet) string { return c.Name }

func (s *Server) listCommandSets(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []summary
	for _, c := range s.commandSets {
		all = append(all, summary{ID: c.ID, Name: c.Name, Description: c.Description})
	}
	s.mu.Unlock()
	writeSearchResult(w, r, commandSetPath, all)
}

func (s *Server) getCommandSet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	c, _ := find(r, s.commandSets, commandSetID, commandSetName)
	s.mu.Unlock()
	if c == nil {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	out := *c
	out.Link = selfLink(r, commandSetPath+"/"+c.ID)
	writeJSON(w, http.StatusOK, map[string]any{"TacacsCommandSets": out})
}

func (s *Server) createCommandSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TacacsCommandSets CommandSet `json:"TacacsCommandSets"`
	}
	if err := decode(r, &req); err != nil {
		ersError(w, r, http.StatusBadRequest, "%v", err)
		return
	}
	c := req.TacacsCommandSets
	if c.Name == "" {
		ersError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	for _, cmd := range c.Commands.List {
		if !slices.Contains([]string{"PERMIT", "DENY", "DENY_ALWAYS"}, cmd.Grant) {
			ersError(w, r, http.StatusBadRequest, "grant must be PERMIT, DENY or DENY_ALWAYS, not %q", cmd.Grant)
			return
		}
	}
	if c.Commands.List == nil {
		c.Commands.List = []Command{}
	}
	c.ID, c.Link = newID(), nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.commandSets, func(o *CommandSet) bool { return o.Name == c.Name }) {
		ersError(w, r, http.StatusBadRequest, "TACACS Command Set with name %s already exists", c.Name)
		return
	}
	s.commandSets = append(s.commandSets, &c)
	created(w, r, commandSetPath, c.ID)
}

func (s *Server) deleteCommandSet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, i := find(r, s.commandSets, commandSetID, commandSetName)
	if i < 0 {
		ersError(w, r, http.StatusNotFound, "Resource not found")
		return
	}
	s.commandSets = slices.Delete(s.commandSets, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}
