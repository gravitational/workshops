package iosxe

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"simulator/ssh"
)

func ca(t *testing.T, cn string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

// cli runs commands as Teleport's provisioning does, failing on errors.
type cli struct {
	t  *testing.T
	sh ssh.Shell
}

func (c cli) run(line string) string {
	c.t.Helper()
	out, _ := c.sh.Run(line)
	if regexp.MustCompile(`(?m)^%\s*(Invalid|Error|Incomplete)`).MatchString(out) {
		c.t.Fatalf("%q: %s", line, out)
	}
	return out
}

func hexChunks(der []byte) []string {
	var lines []string
	for len(der) > 0 {
		n := min(32, len(der))
		lines = append(lines, strings.ToUpper(hex.EncodeToString(der[:n])))
		der = der[n:]
	}
	return lines
}

func TestProvisioning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup.json")
	d, err := New(Config{Hostname: "SW1", StartupConfig: path})
	if err != nil {
		t.Fatal(err)
	}
	c := cli{t, d.Shell(ssh.Session{User: "teleport_x", Identity: "password", Privilege: 15}, nil)}
	if p := c.sh.Prompt(); p != "SW1#" {
		t.Fatalf("prompt %q", p)
	}
	if out := c.run("show privilege"); !strings.Contains(out, "Current privilege level is 15") {
		t.Errorf("show privilege: %q", out)
	}

	c.run("crypto key generate rsa general-keys label TELEPORT-KEY-1 modulus 2048")
	keys := c.run("show crypto key mypubkey rsa")
	m := regexp.MustCompile(`(?m)^Key name: (\S+)$(?:\n.*)*?\n[ \t]*Key Data:((?:\n[ \t]+[0-9A-Fa-f ]+$)*)`).FindStringSubmatch(keys)
	if m == nil || m[1] != "TELEPORT-KEY-1" {
		t.Fatalf("show crypto key:\n%s", keys)
	}
	der, _ := hex.DecodeString(strings.Join(strings.Fields(m[2]), ""))
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}

	hostCA, hostKey := ca(t, "host CA")
	userCA, _ := ca(t, "user CA")
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "SW1"}, DNSNames: []string{"SW1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}, hostCA, pub, hostKey)

	install := func(name string, settings []string, chain ...[2]any) {
		c.run("configure terminal")
		c.run("crypto pki trustpoint " + name)
		for _, s := range settings {
			c.run(s)
		}
		c.run("exit")
		c.run("crypto pki certificate chain " + name)
		for _, entry := range chain {
			c.run(entry[0].(string))
			for _, line := range hexChunks(entry[1].([]byte)) {
				c.run(line)
			}
			c.run("quit")
		}
		c.run("exit")
		c.run("end")
	}
	install("TELEPORT-SERVER-1", []string{"rsakeypair TELEPORT-KEY-1", "revocation-check none"},
		[2]any{"certificate ca 01", hostCA.Raw}, [2]any{"certificate 2A", leafDER})
	install("TELEPORT-USER-1", []string{"enrollment terminal", "revocation-check none", "authorization username subjectname commonname"},
		[2]any{"certificate ca 02", userCA.Raw})
	for _, line := range []string{
		"configure terminal", "ip ssh server certificate profile", "server", "trustpoint sign TELEPORT-SERVER-1", "exit",
		"user", "trustpoint verify TELEPORT-USER-1", "exit", "exit", "end", "write memory",
	} {
		c.run(line)
	}

	check := func(d *Device) {
		t.Helper()
		s := d.SSHSettings()
		if len(s.HostCertificates) != 2 || !s.HostCertificates[0].Equal(mustParse(t, leafDER)) {
			t.Fatalf("host certificates = %v", s.HostCertificates)
		}
		if _, err := s.HostCertificates[0].Verify(x509.VerifyOptions{Roots: s.ClientCAs}); err == nil {
			t.Error("the host certificate verifies against the user CAs")
		}
		if s.ClientCAs == nil || !s.ClientCAs.Equal(poolOf(userCA)) {
			t.Error("client CAs aren't the user trustpoint's CA")
		}
	}
	check(d)
	cfg := c.run("show running-config")
	for _, want := range []string{"crypto pki trustpoint TELEPORT-SERVER-1\n rsakeypair TELEPORT-KEY-1", " certificate ca 01\n", "  trustpoint sign TELEPORT-SERVER-1\n", "  trustpoint verify TELEPORT-USER-1\n"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("running-config lacks %q:\n%s", want, cfg)
		}
	}

	// The saved configuration survives a restart.
	d2, err := New(Config{Hostname: "ignored", StartupConfig: path})
	if err != nil {
		t.Fatal(err)
	}
	check(d2)

	// Removing a bound trustpoint is refused; removing a key asks first.
	c.run("configure terminal")
	if out, _ := c.sh.Run("no crypto pki trustpoint TELEPORT-USER-1"); !strings.Contains(out, "in use") {
		t.Errorf("removing a bound trustpoint: %q", out)
	}
	out := c.run("crypto key zeroize rsa TELEPORT-KEY-1")
	if !strings.HasSuffix(out, "[yes/no]: ") || c.sh.Prompt() != "" {
		t.Fatalf("zeroize didn't ask: %q, prompt %q", out, c.sh.Prompt())
	}
	if out := c.run("yes"); !strings.HasPrefix(out, "\n") {
		t.Errorf("answer output %q doesn't end the question's line", out)
	}
	if p := c.sh.Prompt(); p != "SW1(config)#" {
		t.Errorf("prompt after answer %q", p)
	}
	if s := d.SSHSettings(); len(s.HostCertificates) != 0 {
		t.Errorf("without its key the server trustpoint still serves %v", s.HostCertificates)
	}
}

func TestPrivilegeAndAuthorization(t *testing.T) {
	d, _ := New(Config{Hostname: "SW1"})
	low := d.Shell(ssh.Session{User: "u", Privilege: 1}, nil)
	if p := low.Prompt(); p != "SW1>" {
		t.Errorf("prompt %q", p)
	}
	if out, _ := low.Run("configure terminal"); !strings.Contains(out, "% Invalid input") {
		t.Errorf("privilege 1 configure: %q", out)
	}
	denied := d.Shell(ssh.Session{User: "u", Privilege: 15}, func(cmd string) bool { return !strings.HasPrefix(cmd, "write") })
	if out, _ := denied.Run("write memory"); !strings.Contains(out, "Command authorization failed") {
		t.Errorf("denied command: %q", out)
	}
	if out, _ := denied.Run("show privilege"); out != fmt.Sprintln("Current privilege level is 15") {
		t.Errorf("show privilege: %q", out)
	}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func poolOf(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}
