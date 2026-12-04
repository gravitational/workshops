package ssh

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"testing"
	"time"
)

func TestConfigure(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sw"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	for _, tc := range []struct {
		name     string
		settings Settings
		wantHost []string
		wantUser []string
		wantX509 bool
	}{
		{"plain only", Settings{}, plainHostKeyAlgos, userAuthAlgos, false},
		{"x509 identity", Settings{X509Key: key, HostCertificates: []*x509.Certificate{cert}}, append(slices.Clone(x509HostKeyAlgos), plainHostKeyAlgos...), userAuthAlgos, true},
		{"mismatched key", Settings{X509Key: other, HostCertificates: []*x509.Certificate{cert}}, plainHostKeyAlgos, userAuthAlgos, false},
		{"configured lists", Settings{
			X509Key: key, HostCertificates: []*x509.Certificate{cert},
			HostKeyAlgorithms:   []string{"x509v3-ssh-rsa", "bogus", "rsa-sha2-256"},
			PublicKeyAlgorithms: []string{"rsa-sha2-256"},
		}, []string{"x509v3-ssh-rsa", "rsa-sha2-256"}, []string{"rsa-sha2-256"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &conn{srv: &Server{HostKey: key, Settings: func() Settings { return tc.settings }}}
			c.configure()
			if !slices.Equal(c.hostAlgos, tc.wantHost) || !slices.Equal(c.userAlgos, tc.wantUser) || (c.x509Signer != nil) != tc.wantX509 {
				t.Errorf("host %v user %v x509 %t; want %v %v %t", c.hostAlgos, c.userAlgos, c.x509Signer != nil, tc.wantHost, tc.wantUser, tc.wantX509)
			}
		})
	}
}
