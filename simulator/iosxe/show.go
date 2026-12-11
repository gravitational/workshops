package iosxe

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

// hexBlock formats data the way IOS shows certificates and keys: groups of
// four bytes, eight groups to a line.
func hexBlock(data []byte, indent string) string {
	var b strings.Builder
	for len(data) > 0 {
		line := data[:min(32, len(data))]
		data = data[len(line):]
		b.WriteString(indent)
		for i := 0; i < len(line); i += 4 {
			if i > 0 {
				b.WriteByte(' ')
			}
			fmt.Fprintf(&b, "%X", line[i:min(i+4, len(line))])
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *session) showRunningConfig() string {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.running
	var b strings.Builder
	fmt.Fprintf(&b, "!\n! Last configuration change at %s\n!\n", d.changed.UTC().Format("15:04:05 MST Mon Jan 2 2006"))
	b.WriteString("version 17.12\nservice timestamps debug datetime msec\nservice timestamps log datetime msec\n")
	fmt.Fprintf(&b, "hostname %s\n!\n", c.Hostname)
	b.WriteString("aaa new-model\naaa authentication login default group tacacs+ local\n" +
		"aaa authorization exec default group tacacs+ local\naaa authorization commands 15 default group tacacs+ local\n" +
		"aaa authorization config-commands\n!\ntacacs server ISE\n address ipv4 ise.localhost\n key 7 simulator\n!\n")
	for _, name := range sortedKeys(c.Trustpoints) {
		fmt.Fprintf(&b, "crypto pki trustpoint %s\n", name)
		for _, setting := range c.Trustpoints[name].Settings {
			fmt.Fprintf(&b, " %s\n", setting)
		}
		b.WriteString("!\n")
	}
	b.WriteString("!\n")
	for _, name := range sortedKeys(c.Trustpoints) {
		tp := c.Trustpoints[name]
		if tp.Chain == nil {
			continue
		}
		fmt.Fprintf(&b, "crypto pki certificate chain %s\n", name)
		for _, cc := range tp.Chain {
			kind := "certificate"
			if cc.CA {
				kind = "certificate ca"
			}
			fmt.Fprintf(&b, " %s %s\n%s  \tquit\n", kind, cc.Serial, hexBlock(cc.Certificate.Raw, "  "))
		}
		b.WriteString("!\n")
	}
	if c.ServerSign != "" || len(c.UserVerify) > 0 {
		b.WriteString("ip ssh server certificate profile\n")
		if c.ServerSign != "" {
			fmt.Fprintf(&b, " server\n  trustpoint sign %s\n", c.ServerSign)
		}
		if len(c.UserVerify) > 0 {
			b.WriteString(" user\n")
			for _, name := range c.UserVerify {
				fmt.Fprintf(&b, "  trustpoint verify %s\n", name)
			}
		}
	}
	if c.HostKeyAlgorithms != nil {
		fmt.Fprintf(&b, "ip ssh server algorithm hostkey %s\n", strings.Join(c.HostKeyAlgorithms, " "))
	}
	if c.PublicKeyAlgorithms != nil {
		fmt.Fprintf(&b, "ip ssh server algorithm publickey %s\n", strings.Join(c.PublicKeyAlgorithms, " "))
	}
	b.WriteString("!\nline vty 0 15\n transport input ssh\n!\nend\n")
	body := b.String()
	return fmt.Sprintf("Building configuration...\n\nCurrent configuration : %d bytes\n%s\n", len(body), body)
}

func (s *session) showIPSSH() string {
	s.d.mu.Lock()
	c := s.d.running
	host, user := c.hostKeyAlgorithms(), c.publicKeyAlgorithms()
	s.d.mu.Unlock()
	settings := s.d.SSHSettings()
	var b strings.Builder
	b.WriteString("SSH Enabled - version 2.0\n")
	b.WriteString("Authentication methods:publickey,password\n")
	fmt.Fprintf(&b, "Authentication Publickey Algorithms:%s\n", strings.Join(user, ","))
	fmt.Fprintf(&b, "Hostkey Algorithms:%s\n", strings.Join(host, ","))
	b.WriteString("Encryption Algorithms:aes128-gcm,aes256-gcm\n")
	b.WriteString("MAC Algorithms:hmac-sha2-256-etm@openssh.com,hmac-sha2-256\n")
	b.WriteString("KEX Algorithms:curve25519-sha256,ecdh-sha2-nistp256\n")
	b.WriteString("Authentication timeout: 120 secs; Authentication retries: 3\n")
	b.WriteString("Minimum expected Diffie Hellman key size : 2048 bits\n")
	if len(settings.HostCertificates) > 0 {
		fmt.Fprintf(&b, "X.509 host certificate: %s, issued by %s, valid until %s\n",
			settings.HostCertificates[0].Subject, settings.HostCertificates[0].Issuer, settings.HostCertificates[0].NotAfter.UTC().Format("2006-01-02 15:04 MST"))
	}
	if pub, err := gossh.NewPublicKey(s.d.cfg.HostKey.Public()); err == nil {
		fmt.Fprintf(&b, "IOS Keys in SECSH format(ssh-rsa, base64 encoded): TP-self-signed\n%s\n", base64.StdEncoding.EncodeToString(pub.Marshal()))
	}
	return b.String()
}

func (s *session) showKeys(only string) string {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	var b strings.Builder
	for _, name := range sortedKeys(s.d.running.Keys) {
		if only != "" && name != only {
			continue
		}
		kp := s.d.running.Keys[name]
		der, err := x509.MarshalPKIXPublicKey(&kp.Key.PublicKey)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "%% Key pair was generated at: %s\n", kp.Generated.UTC().Format("15:04:05 MST Jan 2 2006"))
		fmt.Fprintf(&b, "Key name: %s\nKey type: RSA KEYS\n Storage Device: private-config\n Usage: General Purpose Key\n Key is not exportable. Redundancy enabled.\n Key Data:\n", name)
		b.WriteString(hexBlock(der, "  "))
	}
	return b.String()
}

func (s *session) showTrustpoints() string {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	var b strings.Builder
	for _, name := range sortedKeys(s.d.running.Trustpoints) {
		tp := s.d.running.Trustpoints[name]
		fmt.Fprintf(&b, "Trustpoint %s:\n", name)
		for _, cc := range tp.Chain {
			kind := "Certificate"
			if cc.CA {
				kind = "CA certificate"
			}
			fmt.Fprintf(&b, "    %s (serial %s): Subject %s, Issuer %s, valid until %s\n", kind, cc.Serial,
				cc.Certificate.Subject, cc.Certificate.Issuer, cc.Certificate.NotAfter.UTC().Format("2006-01-02 15:04 MST"))
		}
		if key := tp.keyName(); key != "" {
			fmt.Fprintf(&b, "  Key pair: %s\n", key)
		}
	}
	return b.String()
}

func (s *session) showVersion() string {
	return fmt.Sprintf("Cisco IOS XE Software, Version 17.12.04\n"+
		"Simulator IOS Software [Dublin], Catalyst L3 Switch Software (SIM-UNIVERSALK9-M), Version 17.12.4, RELEASE SOFTWARE (fc1)\n\n"+
		"%s uptime is simulated\n", s.d.Hostname())
}
