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
//	host key:     x509v3-rsa2048-sha256, x509v3-ssh-rsa, rsa-sha2-512, rsa-sha2-256, ssh-rsa
//	cipher:       aes128-gcm@openssh.com, aes256-gcm@openssh.com
//	user auth:    publickey with x509v3-rsa2048-sha256, rsa-sha2-512, rsa-sha2-256
//	              or ssh-rsa; password
//	sessions:     an interactive shell (pty optional) and exec, run by Server.Shell
//
// The X.509 host identity, trusted user CAs and offered algorithms come from
// Server.Settings, which is read for every connection, so a simulated switch
// can change them while it runs.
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
	"slices"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// Server is an SSH server with an RSA host key and, optionally, an X.509
// host certificate.
type Server struct {
	// HostKey is the plain RSA host key (at least 2048 bits), offered as
	// rsa-sha2-512, rsa-sha2-256 and ssh-rsa.
	HostKey crypto.Signer
	// Settings returns the settings for a new connection. If nil, the server
	// has no X.509 host identity and accepts no X.509 user certificates.
	Settings func() Settings
	// Password, if set, enables password authentication: it reports whether
	// password is correct for user, and the privilege level of the session.
	Password func(user, password string) (privilege int, ok bool)
	// Shell returns the command line for an authenticated session. A shell
	// request runs it interactively; an exec request runs one command
	// through it.
	Shell func(Session) Shell

	hostSigner gossh.AlgorithmSigner
}

// Settings is the part of a server's configuration that can change while it
// runs.
type Settings struct {
	// X509Key is the private key of HostCertificates[0].
	X509Key crypto.Signer
	// HostCertificates is the X.509 host certificate followed by its
	// issuers. If empty, the X.509 host key algorithms aren't offered.
	HostCertificates []*x509.Certificate
	// ClientCAs verify X.509 user certificates, whose Common Name must be
	// the user name. If nil, any X.509 user certificate is accepted.
	ClientCAs *x509.CertPool
	// HostKeyAlgorithms and PublicKeyAlgorithms list the host key and user
	// public key algorithms to offer, in order of preference. Unsupported
	// names are ignored. If nil, every supported algorithm is offered.
	HostKeyAlgorithms, PublicKeyAlgorithms []string
}

// Session is an authenticated user.
type Session struct {
	User string
	// Identity describes how the user authenticated, e.g. "password" or
	// "certificate CN=alice".
	Identity string
	// Privilege is the session's privilege level: 15 for public key and
	// certificate logins, and what Server.Password returned otherwise.
	Privilege int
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
	signer, err := rsaSigner(s.HostKey)
	if err != nil {
		return fmt.Errorf("ssh: HostKey: %w", err)
	}
	s.hostSigner = signer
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

// rsaSigner returns an SSH signer for an RSA key of at least 2048 bits.
func rsaSigner(key crypto.Signer) (gossh.AlgorithmSigner, error) {
	if key == nil {
		return nil, errors.New("missing key")
	}
	if pub, ok := key.Public().(*rsa.PublicKey); !ok || pub.N.BitLen() < 2048 {
		return nil, errors.New("key must be RSA with at least 2048 bits")
	}
	signer, err := gossh.NewSignerFromSigner(key)
	if err != nil {
		return nil, err
	}
	return signer.(gossh.AlgorithmSigner), nil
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

	settings   Settings
	x509Signer gossh.AlgorithmSigner // nil without an X.509 host identity
	hostAlgos  []string              // offered host key algorithms
	userAlgos  []string              // accepted user public key algorithms
}

// configure snapshots the server's settings for this connection.
func (c *conn) configure() {
	if c.srv.Settings != nil {
		c.settings = c.srv.Settings()
	}
	supportedHost := plainHostKeyAlgos
	if certs := c.settings.HostCertificates; len(certs) > 0 {
		signer, err := rsaSigner(c.settings.X509Key)
		switch {
		case err != nil:
			log.Printf("switch: X.509 host identity disabled: %v", err)
		case !publicKeysEqual(certs[0].PublicKey, c.settings.X509Key.Public()):
			log.Printf("switch: X.509 host identity disabled: the certificate isn't for the key")
		default:
			c.x509Signer = signer
			supportedHost = append(slices.Clone(x509HostKeyAlgos), plainHostKeyAlgos...)
		}
	}
	c.hostAlgos = offered(c.settings.HostKeyAlgorithms, supportedHost)
	c.userAlgos = offered(c.settings.PublicKeyAlgorithms, userAuthAlgos)
}

// offered returns the configured algorithms that are supported, or every
// supported algorithm if none are configured.
func offered(configured, supported []string) []string {
	if configured == nil {
		return supported
	}
	var out []string
	for _, a := range configured {
		if slices.Contains(supported, a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func (c *conn) run() error {
	c.configure()
	if err := c.exchangeVersions(); err != nil {
		return err
	}
	if err := c.kex(nil); err != nil {
		return fmt.Errorf("key exchange: %w", err)
	}
	sess, err := c.auth()
	if err != nil {
		return fmt.Errorf("authentication: %w", err)
	}
	log.Printf("switch: %s authenticated as %s with %s (privilege %d)", c.conn.RemoteAddr(), sess.User, sess.Identity, sess.Privilege)
	return c.sessions(sess)
}

type userAuthRequest struct {
	User    string `sshtype:"50"`
	Service string
	Method  string
	Payload []byte `ssh:"rest"`
}

// auth runs user authentication (RFC 4252): publickey, and password if
// Server.Password is set.
func (c *conn) auth() (Session, error) {
	methods := []string{"publickey"}
	if c.srv.Password != nil {
		methods = append(methods, "password")
	}
	p, err := c.read()
	if err != nil {
		return Session{}, err
	}
	var svc struct {
		Name string `sshtype:"5"`
	}
	if err := gossh.Unmarshal(p, &svc); err != nil || svc.Name != "ssh-userauth" {
		return Session{}, errors.New("expected ssh-userauth service request")
	}
	if err := c.write(struct {
		Name string `sshtype:"6"`
	}{svc.Name}); err != nil {
		return Session{}, err
	}
	for range 20 {
		if p, err = c.read(); err != nil {
			return Session{}, err
		}
		var req userAuthRequest
		if err := gossh.Unmarshal(p, &req); err != nil {
			return Session{}, err
		}
		sess := Session{User: req.User, Privilege: 15}
		switch {
		case req.Service != "ssh-connection":
		case req.Method == "publickey":
			if sess.Identity, err = c.publicKey(req); err == nil && sess.Identity == "" {
				continue // answered a query with PK_OK
			}
		case req.Method == "password" && c.srv.Password != nil:
			sess.Identity, sess.Privilege, err = c.password(req)
		}
		if err != nil {
			log.Printf("switch: %s: rejected %s for %s: %v", c.conn.RemoteAddr(), req.Method, req.User, err)
		} else if sess.Identity != "" {
			return sess, c.send([]byte{52}) // USERAUTH_SUCCESS
		}
		if err := c.write(struct {
			Methods []string `sshtype:"51"`
			Partial bool
		}{methods, false}); err != nil {
			return Session{}, err
		}
	}
	return Session{}, errors.New("too many attempts")
}

// password handles a password request (RFC 4252 §8). Password changes
// aren't supported.
func (c *conn) password(req userAuthRequest) (identity string, privilege int, err error) {
	var pw struct {
		Change   bool
		Password string
		Rest     []byte `ssh:"rest"` // the new password, if Change
	}
	if err := gossh.Unmarshal(req.Payload, &pw); err != nil {
		return "", 0, err
	}
	if pw.Change {
		return "", 0, errors.New("password changes aren't supported")
	}
	privilege, ok := c.srv.Password(req.User, pw.Password)
	if !ok {
		return "", 0, errors.New("wrong password")
	}
	return "password", privilege, nil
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
	if !slices.Contains(c.userAlgos, pk.Algo) {
		return "", fmt.Errorf("algorithm %q not accepted", pk.Algo)
	}
	var pub gossh.PublicKey
	var identity, sigFormat, verifyFormat string
	switch pk.Algo {
	case gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSA:
		k, err := gossh.ParsePublicKey(pk.Blob)
		if err != nil {
			return "", err
		}
		if k.Type() != gossh.KeyAlgoRSA {
			return "", fmt.Errorf("%s key offered as %s", k.Type(), pk.Algo)
		}
		pub, identity = k, "key "+gossh.FingerprintSHA256(k)
		sigFormat, verifyFormat = pk.Algo, pk.Algo
	case algoX509RSASHA256:
		leaf, err := c.userCertificate(req.User, pk.Blob)
		if err != nil {
			return "", err
		}
		if pub, err = gossh.NewPublicKey(leaf.PublicKey); err != nil {
			return "", err
		}
		identity = "certificate " + leaf.Subject.String()
		// rsa2048-sha256 is the same computation as rsa-sha2-256 (RFC 6187 §3.3).
		sigFormat, verifyFormat = sigRSA2048SHA256, gossh.KeyAlgoRSASHA256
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
	if err := pub.Verify(signed, &gossh.Signature{Format: verifyFormat, Blob: sig.Blob}); err != nil {
		return "", err
	}
	return identity, nil
}
