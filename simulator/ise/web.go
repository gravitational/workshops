package ise

import (
	"crypto/tls"
	"html/template"
	"net/http"
	"strings"
)

// TLSConfig returns base with client certificates requested. Handler
// checks them, so it can answer the way ISE does rather than failing the
// handshake.
func TLSConfig(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.ClientAuth = tls.RequestClientCert
	return cfg
}

var homeTemplate = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simulated Cisco ISE</title>
<style>
:root { --bg:#f6f8fa; --fg:#1f2328; --muted:#59636e; --line:#d1d9e0; --card:#fff; --accent:#049fd9; }
@media (prefers-color-scheme: dark) { :root { --bg:#0d1117; --fg:#e6edf3; --muted:#9198a1; --line:#30363d; --card:#151b23; } }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui, sans-serif; }
header { background:#1d2a3a; color:#fff; padding:12px 16px; border-bottom:3px solid var(--accent); }
main { max-width:1100px; margin:0 auto; padding:16px; }
section { background:var(--card); border:1px solid var(--line); border-radius:6px; margin:0 0 16px; overflow-x:auto; }
h2 { font-size:15px; margin:0; padding:10px 12px; border-bottom:1px solid var(--line); }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; padding:6px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; }
code { font-size:12px; }
.muted { color:var(--muted); padding:8px 12px; }
.flash { padding:8px 12px; border-bottom:1px solid var(--line); }
.ok { color:#1a7f37; } .err { color:#cf222e; }
form.import { padding:8px 12px; display:grid; gap:8px; }
textarea { width:100%; box-sizing:border-box; font:12px ui-monospace, monospace; background:var(--bg); color:var(--fg); border:1px solid var(--line); border-radius:4px; padding:6px; }
button { font:inherit; padding:4px 10px; cursor:pointer; }
form.inline { display:inline; }
</style></head><body>
<header><strong>Identity Services Engine</strong> &middot; simulator</header>
<main>
<p class="muted">ERS and Device Admin APIs at <code>https://{{.Host}}</code>. API calls need a client certificate whose Common Name is an ERS admin{{if .Admins}} ({{.Admins}}){{end}}.</p>
<section id="trusted-certificates"><h2>Trusted Certificates</h2>
{{if .Msg}}<p class="flash ok">{{.Msg}}</p>{{end}}{{if .Error}}<p class="flash err">{{.Error}}</p>{{end}}
{{if .CAFile}}
<p class="muted">CAs trusted for client authentication: API calls must present a client certificate they issued. Import Teleport's integration CA here (<code>tctl auth export --type=cisco-ise --integration=NAME</code>, or the certificate the Teleport web UI shows).</p>
{{if .TrustedErr}}<p class="flash err">Couldn't read {{.CAFile}}: {{.TrustedErr}}</p>{{end}}
{{if .Trusted}}<table><tr><th>Subject</th><th>Issuer</th><th>Expires</th><th>SHA-256 fingerprint</th><th></th></tr>
{{range .Trusted}}<tr><td>{{.Subject}}{{if not .CA}}<br><span class="err">not a CA certificate</span>{{end}}</td><td>{{.Issuer}}</td><td>{{.NotAfter.Format "2006-01-02 15:04 MST"}}</td><td><code>{{.Fingerprint}}</code></td>
<td><form class="inline" method="post" action="/admin/trusted-certificates/{{.Fingerprint}}/delete"><button type="submit">Delete</button></form></td></tr>{{end}}
</table>{{else}}<p class="muted">None yet, so ISE rejects every API call.</p>{{end}}
<form class="import" method="post" action="/admin/trusted-certificates" enctype="multipart/form-data">
<label>Certificate file (PEM or DER) <input type="file" name="file" accept=".pem,.crt,.cer,.der"></label>
<label>or paste PEM<textarea name="pem" rows="6" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
<div><button type="submit">Import</button></div>
</form>
{{else}}<p class="muted">Disabled: ISE_CLIENT_CA isn't set, so any client certificate is accepted.</p>{{end}}
</section>
<section><h2>Network Devices</h2><table>
<tr><th>Name</th><th>IP</th><th>Profile</th><th>Groups</th></tr>
{{range .Devices}}<tr><td>{{.Name}}</td><td>{{range .IPList}}{{.IPAddress}}/{{.Mask}} {{end}}</td><td>{{.ProfileName}}</td><td>{{range .Groups}}<code>{{.}}</code><br>{{end}}</td></tr>{{end}}
</table></section>
<section><h2>Device Admin Policy Sets</h2><table>
<tr><th>Rank</th><th>Policy set</th><th>Authentication</th><th>Authorization</th></tr>
{{range .PolicySets}}<tr><td>{{.Rank}}</td><td>{{.Name}}<br><span class="muted">{{.State}}</span></td>
<td>{{range .Authn}}{{.Rule.Rank}}. {{.Rule.Name}} &rarr; {{.IdentitySourceName}}<br>{{end}}</td>
<td>{{range .Authz}}{{.Rule.Rank}}. {{.Rule.Name}} &rarr; {{.Profile}} {{.Commands}}<br>{{end}}</td></tr>{{end}}
</table></section>
<section><h2>Internal Users</h2>
{{if .Users}}<table><tr><th>Name</th><th>Enabled</th><th>Expires</th><th>Identity groups</th></tr>
{{range .Users}}<tr><td>{{.Name}}</td><td>{{.Enabled}}</td><td>{{if .ExpiryDateEnabled}}{{.ExpiryDate}}{{end}}</td><td>{{.Groups}}</td></tr>{{end}}
</table>{{else}}<p class="muted">None. Discovery creates a temporary user while it provisions devices.</p>{{end}}</section>
<section><h2>User Identity Groups</h2><table>
{{range .Groups}}<tr><td>{{.Name}}</td></tr>{{end}}
</table></section>
</main></body></html>`))

// home is a page of ISE's state, for people following along, where they can
// also import trusted certificates.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	type policy struct {
		PolicySet
		Authn []*AuthenticationRule
		Authz []*AuthorizationRule
	}
	type user struct {
		internalUser
		Groups string
	}
	s.mu.Lock()
	data := struct {
		Host, Admins string
		Devices      []NetworkDevice
		PolicySets   []policy
		Users        []user
		Groups       []*IdentityGroup

		CAFile, Msg, Error, TrustedErr string
		Trusted                        []trustedCert
	}{
		Host: r.Host, Admins: strings.Join(s.cfg.AdminUsers, ", "), Groups: s.groups,
		CAFile: s.cfg.ClientCAFile, Msg: r.URL.Query().Get("msg"), Error: r.URL.Query().Get("error"),
	}
	if data.CAFile != "" {
		certs, err := s.readTrustedCerts()
		if err != nil {
			data.TrustedErr = err.Error()
		}
		for _, c := range certs {
			data.Trusted = append(data.Trusted, describe(c))
		}
	}
	for _, d := range s.devices {
		data.Devices = append(data.Devices, d.current())
	}
	for _, p := range s.policySets {
		data.PolicySets = append(data.PolicySets, policy{p.PolicySet, p.authn, p.authz})
	}
	for _, u := range s.users {
		var names []string
		for _, g := range s.groups {
			if strings.Contains(u.IdentityGroups, g.ID) {
				names = append(names, g.Name)
			}
		}
		data.Users = append(data.Users, user{*u, strings.Join(names, ", ")})
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	homeTemplate.Execute(w, data)
}
