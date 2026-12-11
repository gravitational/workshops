// Package iosxe simulates the Cisco IOS XE configuration a switch needs for
// X.509 SSH (RFC 6187): RSA key pairs, PKI trustpoints and certificate
// chains, the SSH server certificate profile, and the SSH algorithm lists.
//
// It is the command line of the simulated switch: [Device.Shell] runs a
// session's commands, and [Device.SSHSettings] turns the running
// configuration into the SSH server's host identity, trusted user CAs and
// algorithms, so configuring a trustpoint changes how the switch serves the
// next connection. "write memory" saves the running configuration, keys
// included, so it survives restarts.
//
// The commands and their output follow IOS XE closely enough for Teleport's
// lib/cisco/device provisioning to configure the switch.
package iosxe

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"simulator/ssh"
)

const (
	algoX509SSHRSA     = "x509v3-ssh-rsa"
	algoX509RSA2048256 = "x509v3-rsa2048-sha256"
)

var (
	// hostKeyAlgorithms are the host key algorithms IOS XE accepts. It
	// doesn't accept x509v3-rsa2048-sha256 as a host key algorithm.
	hostKeyAlgorithms = []string{algoX509SSHRSA, "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	// publicKeyAlgorithms are the user public key algorithms it accepts.
	publicKeyAlgorithms = []string{algoX509RSA2048256, "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
)

// Config configures a [Device].
type Config struct {
	// Hostname is the initial hostname, used until one is configured.
	Hostname string
	// HostKey is the switch's own RSA key, shown by "show ip ssh".
	HostKey crypto.Signer
	// StartupConfig is the file "write memory" saves to and the device
	// loads at start. If empty, nothing is saved.
	StartupConfig string
	// X509Key and X509Certificates are the X.509 host identity used while
	// no server trustpoint is configured (a simulator convenience: a real
	// switch has none).
	X509Key          crypto.Signer
	X509Certificates []*x509.Certificate
	// ClientCAs are trusted for X.509 user certificates in addition to the
	// user trustpoints. With neither, any user certificate is accepted.
	ClientCAs []*x509.Certificate
}

// Device is a simulated IOS XE switch.
type Device struct {
	cfg Config

	mu      sync.Mutex
	running *runningConfig
	changed time.Time
}

// runningConfig is the configuration the CLI changes.
type runningConfig struct {
	Hostname    string
	Keys        map[string]*keyPair
	Trustpoints map[string]*trustpoint
	ServerSign  string
	UserVerify  []string
	// HostKeyAlgorithms and PublicKeyAlgorithms are nil for the defaults.
	HostKeyAlgorithms, PublicKeyAlgorithms []string
}

type keyPair struct {
	Key       *rsa.PrivateKey
	Generated time.Time
}

type trustpoint struct {
	Settings []string
	// Chain is nil until "crypto pki certificate chain" is entered.
	Chain []*chainCertificate
}

type chainCertificate struct {
	CA          bool
	Serial      string
	Certificate *x509.Certificate
}

// New returns a device with its startup configuration, if it has one.
func New(cfg Config) (*Device, error) {
	d := &Device{cfg: cfg, changed: time.Now()}
	d.running = &runningConfig{Hostname: cfg.Hostname, Keys: map[string]*keyPair{}, Trustpoints: map[string]*trustpoint{}}
	if cfg.StartupConfig == "" {
		return d, nil
	}
	data, err := os.ReadFile(cfg.StartupConfig)
	if os.IsNotExist(err) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	running, err := unmarshalConfig(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.StartupConfig, err)
	}
	d.running = running
	log.Printf("switch: loaded startup configuration from %s (%d keys, %d trustpoints)", cfg.StartupConfig, len(running.Keys), len(running.Trustpoints))
	return d, nil
}

// Hostname returns the configured hostname.
func (d *Device) Hostname() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running.Hostname
}

func (c *runningConfig) hostKeyAlgorithms() []string {
	if c.HostKeyAlgorithms != nil {
		return c.HostKeyAlgorithms
	}
	return hostKeyAlgorithms
}

func (c *runningConfig) publicKeyAlgorithms() []string {
	if c.PublicKeyAlgorithms != nil {
		return c.PublicKeyAlgorithms
	}
	return publicKeyAlgorithms
}

// serverIdentity returns the key and certificate chain of the bound server
// trustpoint, if it's complete: its key pair exists and its certificate is
// for that key.
func (c *runningConfig) serverIdentity() (crypto.Signer, []*x509.Certificate) {
	tp := c.Trustpoints[c.ServerSign]
	if tp == nil {
		return nil, nil
	}
	kp := c.Keys[tp.keyName()]
	leaf := tp.identity()
	if kp == nil || leaf == nil || !kp.Key.PublicKey.Equal(leaf.PublicKey) {
		return nil, nil
	}
	certs := []*x509.Certificate{leaf}
	for _, cc := range tp.Chain {
		if cc.CA {
			certs = append(certs, cc.Certificate)
		}
	}
	return kp.Key, certs
}

// SSHSettings returns the SSH server settings of the running configuration.
func (d *Device) SSHSettings() ssh.Settings {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.running
	var s ssh.Settings
	if key, certs := c.serverIdentity(); key != nil {
		s.X509Key, s.HostCertificates = key, certs
	} else {
		s.X509Key, s.HostCertificates = d.cfg.X509Key, d.cfg.X509Certificates
	}
	cas := slices.Clone(d.cfg.ClientCAs)
	for _, name := range c.UserVerify {
		if tp := c.Trustpoints[name]; tp != nil {
			for _, cc := range tp.Chain {
				if cc.CA {
					cas = append(cas, cc.Certificate)
				}
			}
		}
	}
	if len(cas) > 0 {
		s.ClientCAs = x509.NewCertPool()
		for _, ca := range cas {
			s.ClientCAs.AddCert(ca)
		}
	}
	// The simulator also offers x509v3-rsa2048-sha256 host keys wherever
	// x509v3-ssh-rsa is configured.
	for _, a := range c.hostKeyAlgorithms() {
		if a == algoX509SSHRSA {
			s.HostKeyAlgorithms = append(s.HostKeyAlgorithms, algoX509RSA2048256)
		}
		s.HostKeyAlgorithms = append(s.HostKeyAlgorithms, a)
	}
	s.PublicKeyAlgorithms = slices.Clone(c.publicKeyAlgorithms())
	return s
}

func (tp *trustpoint) setting(keyword string) string {
	for _, s := range tp.Settings {
		if k, v, _ := cutWord(s); k == keyword {
			return v
		}
	}
	return ""
}

func (tp *trustpoint) keyName() string {
	name, _, _ := cutWord(tp.setting("rsakeypair"))
	return name
}

// identity returns the trustpoint's one non-CA certificate.
func (tp *trustpoint) identity() *x509.Certificate {
	for _, cc := range tp.Chain {
		if !cc.CA {
			return cc.Certificate
		}
	}
	return nil
}

func (tp *trustpoint) caCertificate() *x509.Certificate {
	for _, cc := range tp.Chain {
		if cc.CA {
			return cc.Certificate
		}
	}
	return nil
}

// inUse reports whether the certificate profile uses the trustpoint.
func (c *runningConfig) inUse(name string) bool {
	return c.ServerSign == name || slices.Contains(c.UserVerify, name)
}

// writeMemory saves the running configuration as the startup configuration.
func (d *Device) writeMemory() error {
	if d.cfg.StartupConfig == "" {
		return nil
	}
	data, err := marshalConfig(d.running)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.cfg.StartupConfig), 0o700); err != nil {
		return err
	}
	tmp := d.cfg.StartupConfig + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.cfg.StartupConfig)
}

// savedConfig is the startup configuration file's format.
type savedConfig struct {
	Hostname            string                     `json:"hostname"`
	Keys                map[string]savedKey        `json:"keys"`
	Trustpoints         map[string]savedTrustpoint `json:"trustpoints"`
	ServerSign          string                     `json:"server_sign,omitempty"`
	UserVerify          []string                   `json:"user_verify,omitempty"`
	HostKeyAlgorithms   []string                   `json:"hostkey_algorithms,omitempty"`
	PublicKeyAlgorithms []string                   `json:"publickey_algorithms,omitempty"`
}

type savedKey struct {
	PEM       string    `json:"pem"`
	Generated time.Time `json:"generated"`
}

type savedTrustpoint struct {
	Settings []string     `json:"settings"`
	Chain    []savedChain `json:"chain"`
}

type savedChain struct {
	CA     bool   `json:"ca"`
	Serial string `json:"serial"`
	DER    []byte `json:"der"`
}

func marshalConfig(c *runningConfig) ([]byte, error) {
	s := savedConfig{
		Hostname: c.Hostname, Keys: map[string]savedKey{}, Trustpoints: map[string]savedTrustpoint{},
		ServerSign: c.ServerSign, UserVerify: c.UserVerify,
		HostKeyAlgorithms: c.HostKeyAlgorithms, PublicKeyAlgorithms: c.PublicKeyAlgorithms,
	}
	for name, kp := range c.Keys {
		block := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(kp.Key)})
		s.Keys[name] = savedKey{PEM: string(block), Generated: kp.Generated}
	}
	for name, tp := range c.Trustpoints {
		st := savedTrustpoint{Settings: tp.Settings}
		if tp.Chain != nil {
			st.Chain = []savedChain{}
		}
		for _, cc := range tp.Chain {
			st.Chain = append(st.Chain, savedChain{CA: cc.CA, Serial: cc.Serial, DER: cc.Certificate.Raw})
		}
		s.Trustpoints[name] = st
	}
	return json.MarshalIndent(s, "", "  ")
}

func unmarshalConfig(data []byte) (*runningConfig, error) {
	var s savedConfig
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&s); err != nil {
		return nil, err
	}
	c := &runningConfig{
		Hostname: s.Hostname, Keys: map[string]*keyPair{}, Trustpoints: map[string]*trustpoint{},
		ServerSign: s.ServerSign, UserVerify: s.UserVerify,
		HostKeyAlgorithms: s.HostKeyAlgorithms, PublicKeyAlgorithms: s.PublicKeyAlgorithms,
	}
	for name, sk := range s.Keys {
		block, _ := pem.Decode([]byte(sk.PEM))
		if block == nil {
			return nil, fmt.Errorf("key %s: invalid PEM", name)
		}
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", name, err)
		}
		c.Keys[name] = &keyPair{Key: key, Generated: sk.Generated}
	}
	for name, st := range s.Trustpoints {
		tp := &trustpoint{Settings: st.Settings}
		if st.Chain != nil {
			tp.Chain = []*chainCertificate{}
		}
		for _, sc := range st.Chain {
			cert, err := x509.ParseCertificate(sc.DER)
			if err != nil {
				return nil, fmt.Errorf("trustpoint %s: %w", name, err)
			}
			tp.Chain = append(tp.Chain, &chainCertificate{CA: sc.CA, Serial: sc.Serial, Certificate: cert})
		}
		c.Trustpoints[name] = tp
	}
	return c, nil
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
