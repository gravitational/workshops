package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// microsoftNames are aliased to this container inside Docker only. They are
// always served with the internal simulator CA, which only Teleport trusts,
// so no certificate your host trusts is ever valid for Microsoft's domains.
var microsoftNames = []string{"login.microsoftonline.com", "graph.microsoft.com"}

// awsNames are AWS STS's real hostnames, aliased to this container the same
// way: Teleport's Auth Service sends the IAM join method's presigned
// sts:GetCallerIdentity request to the host the joining node signed it for.
var awsNames = []string{"sts.amazonaws.com", "sts.us-east-1.amazonaws.com", "sts.us-west-2.amazonaws.com"}

// internalOnlyNames are always served with the internal simulator CA: the
// Microsoft and AWS STS names, and ISE, whose server certificate (like a real
// ISE's) is from a private CA that Teleport trusts (SSL_CERT_DIR, or the
// integration's ca_cert).
var internalOnlyNames = append(append([]string{"ise.localhost"}, microsoftNames...), awsNames...)

// internalNames are the names on the internal-CA server certificate. Besides
// the internal-only names it covers everything else too, as a fallback when no
// trusted (mkcert) certificate is configured.
var internalNames = append([]string{
	"localhost", "duo.localhost", "okta.localhost", "entra.localhost", "github.localhost", "aws.localhost", "simulator",
}, internalOnlyNames...)

func caCertTemplate() *x509.Certificate {
	return &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Simulator CA", Organization: []string{"Simulator"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
}

// serverTLSConfig loads (or creates) the simulator CA and issues a fresh
// server certificate from it. The CA is stable across restarts; the server
// cert is reissued each start so its names always match internalNames.
//
// If exportDir is set, the CA certificate is written there as
// simulator-ca.crt so other containers (Teleport) can trust it.
//
// If certFile and keyFile are set (a browser-trusted certificate, e.g. from
// mkcert), it is served for every name it covers except the Microsoft ones.
// Names it doesn't cover (e.g. aws.localhost, in certs made before it was
// added to `make certs`) get the internal certificate, which Teleport trusts.
func serverTLSConfig(dataDir, exportDir, certFile, keyFile string) (*tls.Config, error) {
	caKey, caCert, err := loadOrCreateKeyPair(dataDir, "ca", caCertTemplate())
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	if exportDir != "" {
		if err := os.MkdirAll(exportDir, 0o755); err != nil {
			return nil, err
		}
		path := filepath.Join(exportDir, "simulator-ca.crt")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0o644); err != nil {
			return nil, err
		}
		log.Printf("tls: exported CA certificate to %s", path)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: internalNames[0], Organization: []string{"Simulator"}},
		DNSNames:     internalNames,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	internal := &tls.Certificate{Certificate: [][]byte{der, caCert.Raw}, PrivateKey: key}

	if certFile == "" || keyFile == "" {
		return &tls.Config{Certificates: []tls.Certificate{*internal}}, nil
	}
	trusted, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", certFile, err)
	}
	leaf, err := x509.ParseCertificate(trusted.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", certFile, err)
	}
	log.Printf("tls: serving %s (internal CA only for %s)", certFile, strings.Join(internalOnlyNames, ", "))
	for _, name := range internalNames {
		if strings.HasSuffix(name, ".localhost") && leaf.VerifyHostname(name) != nil {
			log.Printf("tls: %s doesn't cover %s; serving the internal CA's certificate for it (run `make certs` to fix)", certFile, name)
		}
	}
	return &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := strings.ToLower(hello.ServerName)
		if slices.Contains(internalOnlyNames, name) || (name != "" && leaf.VerifyHostname(name) != nil) {
			return internal, nil
		}
		return &trusted, nil
	}}, nil
}
