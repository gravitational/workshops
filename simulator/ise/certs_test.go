package ise

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// TestTrustedCertificates imports a CA on the status page, checks that API
// client certificates it issued are accepted only while it's trusted.
func TestTrustedCertificates(t *testing.T) {
	ca, caKey := newCert(t, "integration CA", nil, nil, true)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	caFile := filepath.Join(t.TempDir(), "cisco-ise-ca", "ca.pem") // doesn't exist yet

	s := New(Config{ClientCAFile: caFile, AdminUsers: []string{"teleport-discovery"}})
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	cert, key := newCert(t, "teleport-discovery", ca, caKey, false)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}
	api := &http.Client{Transport: tr}
	// The browser: no client certificate, and it doesn't follow redirects so
	// the tests can read the message.
	browser := srv.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	devices := srv.URL + "/ers/config/networkdevice"
	if code := call(t, api, "GET", devices, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("before import: got %d, want 401", code)
	}
	if page := get(t, browser, srv.URL+"/"); !strings.Contains(page, "None yet") {
		t.Fatalf("status page doesn't say no certificates are trusted:\n%s", page)
	}

	// Import by file upload.
	msg := postForm(t, browser, srv.URL+"/admin/trusted-certificates", "", caPEM)
	if !strings.Contains(msg, "Imported CN=integration CA") {
		t.Fatalf("import: got message %q", msg)
	}
	if code := call(t, api, "GET", devices, nil, nil); code != http.StatusOK {
		t.Fatalf("after import: got %d, want 200", code)
	}
	fp := describe(ca).Fingerprint
	if page := get(t, browser, srv.URL+"/"); !strings.Contains(page, fp) {
		t.Fatalf("status page doesn't list fingerprint %s", fp)
	}

	// Importing it again, pasted this time, changes nothing.
	if msg := postForm(t, browser, srv.URL+"/admin/trusted-certificates", string(caPEM), nil); !strings.Contains(msg, "already trusted") {
		t.Fatalf("second import: got message %q", msg)
	}
	certs, err := s.readTrustedCerts()
	if err != nil || len(certs) != 1 {
		t.Fatalf("trusted certificates = %d (%v), want 1", len(certs), err)
	}

	// Garbage is rejected and the file is kept.
	if msg := postForm(t, browser, srv.URL+"/admin/trusted-certificates", "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----", nil); !strings.Contains(msg, "Couldn't import") {
		t.Fatalf("invalid import: got message %q", msg)
	}
	if code := call(t, api, "GET", devices, nil, nil); code != http.StatusOK {
		t.Fatalf("after invalid import: got %d, want 200", code)
	}

	// Deleting it makes ISE reject the client certificate again.
	if msg := postForm(t, browser, srv.URL+"/admin/trusted-certificates/"+fp+"/delete", "", nil); !strings.Contains(msg, "Deleted CN=integration CA") {
		t.Fatalf("delete: got message %q", msg)
	}
	if code := call(t, api, "GET", devices, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("after delete: got %d, want 401", code)
	}
}

func TestTrustedCertificatesDisabled(t *testing.T) {
	s := New(Config{})
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	browser := srv.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if msg := postForm(t, browser, srv.URL+"/admin/trusted-certificates", "x", nil); !strings.Contains(msg, "disabled") {
		t.Fatalf("got message %q", msg)
	}
}

func get(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// postForm posts the import form (pasted PEM and an optional file) and
// returns the message the redirect carries.
func postForm(t *testing.T, c *http.Client, u, pasted string, file []byte) string {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("pem", pasted)
	if file != nil {
		fw, _ := mw.CreateFormFile("file", "ca.pem")
		fw.Write(file)
	}
	mw.Close()
	resp, err := c.Post(u, mw.FormDataContentType(), &body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST %s: got %d, want 303", u, resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query().Get("msg") + loc.Query().Get("error")
}
