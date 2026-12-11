package ise

// TACACS+ device administration: how ISE decides a device login and the
// commands a session may run. The simulated switch calls these in place of
// sending TACACS+ packets.

import (
	"cmp"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Login is an authenticated and authorized device administration session.
type Login struct {
	User string
	// Privilege is the shell profile's priv-lvl.
	Privilege int
	// ShellProfile and CommandSets are what the authorization rule assigned.
	ShellProfile string
	CommandSets  []string
	// PolicySet, AuthenticationRule and AuthorizationRule are the policy
	// that matched, as in ISE's TACACS live logs.
	PolicySet, AuthenticationRule, AuthorizationRule string
}

// attributes are a request's dictionary attributes, keyed by
// "Dictionary:Attribute". Some, such as IdentityGroup:Name, have several
// values.
type attributes map[string][]string

var operators = map[string]func(got, want string) bool{
	"equals":        strings.EqualFold,
	"notEquals":     func(a, b string) bool { return !strings.EqualFold(a, b) },
	"contains":      func(a, b string) bool { return strings.Contains(strings.ToLower(a), strings.ToLower(b)) },
	"notContains":   func(a, b string) bool { return !strings.Contains(strings.ToLower(a), strings.ToLower(b)) },
	"startsWith":    func(a, b string) bool { return strings.HasPrefix(strings.ToLower(a), strings.ToLower(b)) },
	"notStartsWith": func(a, b string) bool { return !strings.HasPrefix(strings.ToLower(a), strings.ToLower(b)) },
	"endsWith":      func(a, b string) bool { return strings.HasSuffix(strings.ToLower(a), strings.ToLower(b)) },
	"notEndsWith":   func(a, b string) bool { return !strings.HasSuffix(strings.ToLower(a), strings.ToLower(b)) },
	"matches": func(a, b string) bool {
		re, err := regexp.Compile("(?i)" + b)
		return err == nil && re.MatchString(a)
	},
}

// matches evaluates a condition. A nil or empty condition matches
// everything, as it does for the Default policy set and rules.
func (attrs attributes) matches(c *Condition) bool {
	if c == nil || c.ConditionType == "" {
		return true
	}
	var result bool
	switch c.ConditionType {
	case "ConditionAttributes":
		op := operators[c.Operator]
		values := attrs[c.DictionaryName+":"+c.AttributeName]
		want := cmp.Or(c.AttributeValue, c.DictionaryValue)
		if strings.HasPrefix(c.Operator, "not") {
			// A negative operator holds only if no value fails it.
			result = op != nil && !slices.ContainsFunc(values, func(v string) bool { return !op(v, want) })
		} else {
			result = op != nil && slices.ContainsFunc(values, func(v string) bool { return op(v, want) })
		}
	case "ConditionAndBlock":
		result = !slices.ContainsFunc(c.Children, func(child Condition) bool { return !attrs.matches(&child) })
	case "ConditionOrBlock":
		result = slices.ContainsFunc(c.Children, func(child Condition) bool { return attrs.matches(&child) })
	}
	return result != c.IsNegate
}

// DeviceAdminLogin authenticates and authorizes a TACACS+ login to device
// the way ISE does: the first enabled policy set that matches the request
// picks the authentication rule, which checks the identity source, and the
// authorization rule, which assigns the shell profile and command sets.
func (s *Server) DeviceAdminLogin(device, user, password string) (*Login, error) {
	login, err := s.deviceAdminLogin(device, user, password)
	if err != nil {
		log.Printf("ise: tacacs+: %s login to %s failed: %v", user, device, err)
		return nil, err
	}
	log.Printf("ise: tacacs+: %s logged in to %s: policy set %q, authentication rule %q, authorization rule %q, shell profile %q (priv-lvl %d), command sets %v",
		user, device, login.PolicySet, login.AuthenticationRule, login.AuthorizationRule, login.ShellProfile, login.Privilege, login.CommandSets)
	return login, nil
}

func (s *Server) deviceAdminLogin(device, user, password string) (*Login, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs := attributes{
		"Network Access:Protocol": {"TACACS+"},
		"Network Access:UserName": {user},
		"DEVICE:Device Name":      {device},
	}
	login := &Login{User: user}

	policy := firstEnabled(s.policySets, func(p *policySet) (string, *Condition) { return p.State, p.Condition }, attrs)
	if policy == nil {
		return nil, fmt.Errorf("no policy set matched")
	}
	login.PolicySet = policy.Name

	authn := firstEnabled(policy.authn, func(r *AuthenticationRule) (string, *Condition) { return r.Rule.State, r.Rule.Condition }, attrs)
	if authn == nil {
		return nil, fmt.Errorf("no authentication rule in policy set %q matched", policy.Name)
	}
	login.AuthenticationRule = authn.Rule.Name
	if authn.IdentitySourceName != internalUsersSource && authn.IdentitySourceName != defaultIdentitySource {
		return nil, fmt.Errorf("authentication rule %q: identity source %q isn't available (%s)", authn.Rule.Name, authn.IdentitySourceName, authn.IfProcessFail)
	}
	i := slices.IndexFunc(s.users, func(u *internalUser) bool { return u.Name == user })
	if i < 0 {
		return nil, fmt.Errorf("authentication rule %q: user not found in %s (%s)", authn.Rule.Name, authn.IdentitySourceName, authn.IfUserNotFound)
	}
	u := s.users[i]
	switch {
	case !u.Enabled:
		return nil, fmt.Errorf("authentication rule %q: user is disabled (%s)", authn.Rule.Name, authn.IfAuthFail)
	case u.expired(time.Now()):
		return nil, fmt.Errorf("authentication rule %q: user expired on %s (%s)", authn.Rule.Name, u.ExpiryDate, authn.IfAuthFail)
	case u.Password != password:
		return nil, fmt.Errorf("authentication rule %q: wrong password (%s)", authn.Rule.Name, authn.IfAuthFail)
	}
	for _, id := range u.groupIDs() {
		if j := slices.IndexFunc(s.groups, func(g *IdentityGroup) bool { return g.ID == id }); j >= 0 {
			attrs["IdentityGroup:Name"] = append(attrs["IdentityGroup:Name"], "User Identity Groups:"+s.groups[j].Name)
		}
	}
	attrs["InternalUser:Name"] = []string{user}

	authz := firstEnabled(policy.authz, func(r *AuthorizationRule) (string, *Condition) { return r.Rule.State, r.Rule.Condition }, attrs)
	if authz == nil {
		return nil, fmt.Errorf("no authorization rule in policy set %q matched", policy.Name)
	}
	login.AuthorizationRule, login.ShellProfile, login.CommandSets = authz.Rule.Name, authz.Profile, slices.Clone(authz.Commands)
	if authz.Profile == denyAllShellProfile {
		return nil, fmt.Errorf("authorization rule %q assigns %s (user groups %v)", authz.Rule.Name, denyAllShellProfile, attrs["IdentityGroup:Name"])
	}
	j := slices.IndexFunc(s.shellProfiles, func(p *ShellProfile) bool { return p.Name == authz.Profile })
	if j < 0 {
		return nil, fmt.Errorf("authorization rule %q: shell profile %q doesn't exist", authz.Rule.Name, authz.Profile)
	}
	login.Privilege = s.shellProfiles[j].privilege()
	return login, nil
}

// firstEnabled returns the first enabled item, in rank order, whose
// condition matches.
func firstEnabled[T any](items []*T, get func(*T) (state string, cond *Condition), attrs attributes) *T {
	for _, it := range items {
		if state, cond := get(it); state == "enabled" && attrs.matches(cond) {
			return it
		}
	}
	return nil
}

// AuthorizeCommand reports whether the login's command sets permit command,
// as ISE answers a TACACS+ command authorization request: any matching
// DENY_ALWAYS entry denies it; otherwise it's permitted if any command set
// permits it, by a PERMIT entry or by permitting unmatched commands.
func (s *Server) AuthorizeCommand(login *Login, command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return true
	}
	name, args := fields[0], strings.Join(fields[1:], " ")
	s.mu.Lock()
	defer s.mu.Unlock()
	matches := func(c Command) bool {
		if c.Command != "*" && !strings.EqualFold(c.Command, name) {
			return false
		}
		return c.Arguments == "" || operators["matches"](args, c.Arguments)
	}
	permitted := false
	for _, setName := range login.CommandSets {
		i := slices.IndexFunc(s.commandSets, func(c *CommandSet) bool { return c.Name == setName })
		if i < 0 {
			continue
		}
		set := s.commandSets[i]
		grant := ""
		for _, c := range set.Commands.List {
			if matches(c) {
				if c.Grant == "DENY_ALWAYS" {
					log.Printf("ise: tacacs+: %s: %q denied by command set %q", login.User, command, set.Name)
					return false
				}
				if grant == "" {
					grant = c.Grant
				}
			}
		}
		if grant == "PERMIT" || (grant == "" && set.PermitUnmatched) {
			permitted = true
		}
	}
	if !permitted {
		log.Printf("ise: tacacs+: %s: %q denied by command sets %v", login.User, command, login.CommandSets)
	}
	return permitted
}
