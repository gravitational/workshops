// Package ssh is a minimal SSH server that authenticates users with RFC 6187
// X.509 certificates, for simulating network switches.
//
// golang.org/x/crypto/ssh can present an X.509 host key, but it can't accept
// X.509 user keys: its server parses every client key with ssh.ParsePublicKey
// and has no hook for other formats. Its transport, user authentication and
// channel layers aren't exported, so this package implements just those three
// (RFC 4253, 4252, 4254) and uses x/crypto/ssh for everything else: wire
// encoding, plain key parsing, and RSA signing and verification.
//
// It supports:
//
//	key exchange: curve25519-sha256, ecdh-sha2-nistp256
//	host key:     x509v3-rsa2048-sha256, x509v3-ssh-rsa
//	cipher:       aes128-gcm@openssh.com, aes256-gcm@openssh.com
//	user auth:    publickey with rsa-sha2-256 or x509v3-rsa2048-sha256; password
//	sessions:     an interactive shell (pty optional) and exec, run by Server.Shell
package ssh

import (
	"bufio"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// Server is an SSH server with an X.509 host certificate.
type Server struct {
	// HostKey is the host certificate's RSA private key (at least 2048 bits).
	HostKey crypto.Signer
	// HostCertificates is the host certificate followed by its issuers.
	HostCertificates []*x509.Certificate
	// ClientCAs verify X.509 user certificates, whose Common Name must be
	// the user name. If nil, any X.509 user certificate is accepted.
	ClientCAs *x509.CertPool
	// Password, if set, enables password authentication: it reports whether
	// password is correct for user.
	Password func(user, password string) bool
	// Shell returns the command line for an authenticated user's session.
	// A shell request runs it interactively; an exec request runs one
	// command through it.
	Shell func(user, identity string) Shell

	signer gossh.AlgorithmSigner
}

// ListenAndServe listens on addr and serves SSH connections.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve serves SSH connections on ln.
func (s *Server) Serve(ln net.Listener) error {
	if len(s.HostCertificates) == 0 || !publicKeysEqual(s.HostCertificates[0].PublicKey, s.HostKey.Public()) {
		return errors.New("ssh: HostCertificates must start with HostKey's certificate")
	}
	if pub, ok := s.HostKey.Public().(*rsa.PublicKey); !ok || pub.N.BitLen() < 2048 {
		return errors.New("ssh: HostKey must be RSA with at least 2048 bits")
	}
	signer, err := gossh.NewSignerFromSigner(s.HostKey)
	if err != nil {
		return err
	}
	s.signer = signer.(gossh.AlgorithmSigner)
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer nc.Close()
			nc.SetDeadline(time.Now().Add(10 * time.Minute))
			c := &conn{srv: s, conn: nc, r: bufio.NewReader(nc)}
			if err := c.run(); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("switch: %s: %v", nc.RemoteAddr(), err)
			}
		}()
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// conn is one client connection.
type conn struct {
	srv           *Server
	conn          net.Conn
	r             *bufio.Reader
	clientVersion []byte
	sessionID     []byte
	in, out       *gcmState // nil until the first NEWKEYS
}

func (c *conn) run() error {
	if err := c.exchangeVersions(); err != nil {
		return err
	}
	if err := c.kex(nil); err != nil {
		return fmt.Errorf("key exchange: %w", err)
	}
	user, identity, err := c.auth()
	if err != nil {
		return fmt.Errorf("authentication: %w", err)
	}
	log.Printf("switch: %s authenticated as %s with %s", c.conn.RemoteAddr(), user, identity)
	return c.sessions(user, identity)
}

type userAuthRequest struct {
	User    string `sshtype:"50"`
	Service string
	Method  string
	Payload []byte `ssh:"rest"`
}

// auth runs user authentication (RFC 4252): publickey, and password if
// Server.Password is set.
func (c *conn) auth() (user, identity string, err error) {
	methods := []string{"publickey"}
	if c.srv.Password != nil {
		methods = append(methods, "password")
	}
	p, err := c.read()
	if err != nil {
		return "", "", err
	}
	var svc struct {
		Name string `sshtype:"5"`
	}
	if err := gossh.Unmarshal(p, &svc); err != nil || svc.Name != "ssh-userauth" {
		return "", "", errors.New("expected ssh-userauth service request")
	}
	if err := c.write(struct {
		Name string `sshtype:"6"`
	}{svc.Name}); err != nil {
		return "", "", err
	}
	for range 20 {
		if p, err = c.read(); err != nil {
			return "", "", err
		}
		var req userAuthRequest
		if err := gossh.Unmarshal(p, &req); err != nil {
			return "", "", err
		}
		var id string
		switch {
		case req.Service != "ssh-connection":
		case req.Method == "publickey":
			if id, err = c.publicKey(req); err == nil && id == "" {
				continue // answered a query with PK_OK
			}
		case req.Method == "password" && c.srv.Password != nil:
			id, err = c.password(req)
		}
		if err != nil {
			log.Printf("switch: %s: rejected %s for %s: %v", c.conn.RemoteAddr(), req.Method, req.User, err)
		} else if id != "" {
			return req.User, id, c.send([]byte{52}) // USERAUTH_SUCCESS
		}
		if err := c.write(struct {
			Methods []string `sshtype:"51"`
			Partial bool
		}{methods, false}); err != nil {
			return "", "", err
		}
	}
	return "", "", errors.New("too many attempts")
}

// password handles a password request (RFC 4252 §8). Password changes
// aren't supported.
func (c *conn) password(req userAuthRequest) (string, error) {
	var pw struct {
		Change   bool
		Password string
		Rest     []byte `ssh:"rest"` // the new password, if Change
	}
	if err := gossh.Unmarshal(req.Payload, &pw); err != nil {
		return "", err
	}
	if pw.Change || !c.srv.Password(req.User, pw.Password) {
		return "", errors.New("wrong password")
	}
	return "password", nil
}

// publicKey handles a publickey request (RFC 4252 §7). It returns the
// identity once a signature verifies, or "" after answering a query.
func (c *conn) publicKey(req userAuthRequest) (string, error) {
	var pk struct {
		HasSig bool
		Algo   string
		Blob   []byte
		Sig    []byte `ssh:"rest"`
	}
	if err := gossh.Unmarshal(req.Payload, &pk); err != nil {
		return "", err
	}
	var pub gossh.PublicKey
	var identity, sigFormat string
	switch pk.Algo {
	case gossh.KeyAlgoRSASHA256:
		k, err := gossh.ParsePublicKey(pk.Blob)
		if err != nil {
			return "", err
		}
		if k.Type() != gossh.KeyAlgoRSA {
			return "", fmt.Errorf("%s key offered as %s", k.Type(), pk.Algo)
		}
		pub, identity, sigFormat = k, "key "+gossh.FingerprintSHA256(k), gossh.KeyAlgoRSASHA256
	case algoX509RSASHA256:
		leaf, err := c.srv.userCertificate(req.User, pk.Blob)
		if err != nil {
			return "", err
		}
		if pub, err = gossh.NewPublicKey(leaf.PublicKey); err != nil {
			return "", err
		}
		identity, sigFormat = "certificate "+leaf.Subject.String(), sigRSA2048SHA256
	default:
		return "", fmt.Errorf("algorithm %q not accepted", pk.Algo)
	}
	if !pk.HasSig {
		return "", c.write(struct {
			Algo string `sshtype:"60"`
			Blob []byte
		}{pk.Algo, pk.Blob})
	}
	var wrapped struct{ Sig []byte }
	var sig gossh.Signature
	if err := gossh.Unmarshal(pk.Sig, &wrapped); err != nil {
		return "", err
	}
	if err := gossh.Unmarshal(wrapped.Sig, &sig); err != nil {
		return "", err
	}
	if sig.Format != sigFormat {
		return "", fmt.Errorf("signature format %q, want %q", sig.Format, sigFormat)
	}
	signed := gossh.Marshal(struct {
		SessionID             []byte
		Type                  byte
		User, Service, Method string
		HasSig                bool
		Algo                  string
		Blob                  []byte
	}{c.sessionID, 50, req.User, req.Service, req.Method, true, pk.Algo, pk.Blob})
	// rsa2048-sha256 is the same computation as rsa-sha2-256 (RFC 6187 §3.3).
	if err := pub.Verify(signed, &gossh.Signature{Format: gossh.KeyAlgoRSASHA256, Blob: sig.Blob}); err != nil {
		return "", err
	}
	return identity, nil
}
