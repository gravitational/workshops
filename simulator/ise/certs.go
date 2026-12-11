package ise

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Trusted Certificates, like ISE's Administration > System > Certificates >
// Trusted Certificates page: the CAs trusted for API client certificates
// (certificate-based API authentication). They're kept in
// [Config.ClientCAFile], so a CA imported here is trusted from the next
// request, and one written to the file directly shows up here.

// trustedCert describes a trusted certificate on the status page.
type trustedCert struct {
	Subject, Issuer string
	NotAfter        time.Time
	Fingerprint     string // SHA-256 of the DER, hex
	CA              bool
}

func describe(c *x509.Certificate) trustedCert {
	sum := sha256.Sum256(c.Raw)
	return trustedCert{
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		NotAfter:    c.NotAfter,
		Fingerprint: hex.EncodeToString(sum[:]),
		CA:          c.IsCA,
	}
}

// certRoutes serves the Trusted Certificates form posts. Like the status
// page, they need no admin certificate: they're for people using a browser.
func (s *Server) certRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/trusted-certificates", s.importTrustedCerts)
	mux.HandleFunc("POST /admin/trusted-certificates/{fingerprint}/delete", s.deleteTrustedCert)
}

// readTrustedCerts returns the certificates in the client CA file. A missing
// file means none.
func (s *Server) readTrustedCerts() ([]*x509.Certificate, error) {
	data, err := os.ReadFile(s.cfg.ClientCAFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseCerts(data)
}

// parseCerts parses PEM certificates, or a single DER certificate.
func parseCerts(data []byte) ([]*x509.Certificate, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN")) {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("not a PEM or DER certificate: %v", err)
		}
		return []*x509.Certificate{c}, nil
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate: %v", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no CERTIFICATE blocks found")
	}
	return certs, nil
}

// writeTrustedCerts replaces the client CA file, atomically so that a
// request never sees half a file.
func (s *Server) writeTrustedCerts(certs []*x509.Certificate) error {
	var buf bytes.Buffer
	for _, c := range certs {
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	dir := filepath.Dir(s.cfg.ClientCAFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".trusted-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.cfg.ClientCAFile)
}

// importTrustedCerts adds the certificates from the form's file or pasted
// PEM to the trusted certificates.
func (s *Server) importTrustedCerts(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ClientCAFile == "" {
		redirectHome(w, r, "", "Trusted certificates are disabled: ISE_CLIENT_CA isn't set, so any client certificate is accepted.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		redirectHome(w, r, "", "Couldn't read the form: "+err.Error())
		return
	}
	data := []byte(r.FormValue("pem"))
	if f, _, err := r.FormFile("file"); err == nil {
		b, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			redirectHome(w, r, "", "Couldn't read the file: "+err.Error())
			return
		}
		data = append(append(data, '\n'), b...)
	}
	added, err := parseCerts(data)
	if err != nil {
		redirectHome(w, r, "", "Couldn't import the certificate: "+err.Error())
		return
	}
	if len(added) == 0 {
		redirectHome(w, r, "", "Choose a certificate file or paste a PEM certificate.")
		return
	}

	s.certMu.Lock()
	defer s.certMu.Unlock()
	certs, err := s.readTrustedCerts()
	if err != nil {
		redirectHome(w, r, "", "Couldn't read the trusted certificates: "+err.Error())
		return
	}
	var names []string
	for _, c := range added {
		if !containsCert(certs, c) {
			certs = append(certs, c)
			names = append(names, c.Subject.String())
		}
	}
	if len(names) == 0 {
		redirectHome(w, r, "The certificate is already trusted.", "")
		return
	}
	if err := s.writeTrustedCerts(certs); err != nil {
		redirectHome(w, r, "", "Couldn't save the trusted certificates: "+err.Error())
		return
	}
	log.Printf("ise: trusted certificates: imported %s", strings.Join(names, "; "))
	redirectHome(w, r, "Imported "+strings.Join(names, "; ")+". It's trusted for client authentication.", "")
}

// deleteTrustedCert removes a trusted certificate by its fingerprint.
func (s *Server) deleteTrustedCert(w http.ResponseWriter, r *http.Request) {
	fp := r.PathValue("fingerprint")
	s.certMu.Lock()
	defer s.certMu.Unlock()
	certs, err := s.readTrustedCerts()
	if err != nil {
		redirectHome(w, r, "", "Couldn't read the trusted certificates: "+err.Error())
		return
	}
	var kept []*x509.Certificate
	var removed string
	for _, c := range certs {
		if describe(c).Fingerprint == fp {
			removed = c.Subject.String()
			continue
		}
		kept = append(kept, c)
	}
	if removed == "" {
		redirectHome(w, r, "", "No trusted certificate has that fingerprint.")
		return
	}
	if err := s.writeTrustedCerts(kept); err != nil {
		redirectHome(w, r, "", "Couldn't save the trusted certificates: "+err.Error())
		return
	}
	log.Printf("ise: trusted certificates: deleted %s", removed)
	redirectHome(w, r, "Deleted "+removed+".", "")
}

func containsCert(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, have := range certs {
		if have.Equal(c) {
			return true
		}
	}
	return false
}

// redirectHome sends the browser back to the status page's Trusted
// Certificates section with a message.
func redirectHome(w http.ResponseWriter, r *http.Request, msg, errMsg string) {
	q := url.Values{}
	if msg != "" {
		q.Set("msg", msg)
	}
	if errMsg != "" {
		q.Set("error", errMsg)
	}
	http.Redirect(w, r, "/?"+q.Encode()+"#trusted-certificates", http.StatusSeeOther)
}
