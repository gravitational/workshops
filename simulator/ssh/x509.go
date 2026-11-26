package ssh

// RFC 6187 X.509 public keys and signatures.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	gossh "golang.org/x/crypto/ssh"
)

const (
	algoX509RSA       = "x509v3-ssh-rsa"        // signs as ssh-rsa (SHA-1)
	algoX509RSASHA256 = "x509v3-rsa2048-sha256" // signs as rsa2048-sha256
	sigRSA2048SHA256  = "rsa2048-sha256"        // same computation as rsa-sha2-256
)

var (
	hostKeyAlgos  = []string{algoX509RSASHA256, algoX509RSA}
	userAuthAlgos = []string{gossh.KeyAlgoRSASHA256, algoX509RSASHA256}
)

// hostKey returns the RFC 6187 §2.1 host key: algorithm, certificates, no OCSP.
func (s *Server) hostKey(algo string) []byte {
	b := gossh.Marshal(struct {
		Algo string
		N    uint32
	}{algo, uint32(len(s.HostCertificates))})
	for _, cert := range s.HostCertificates {
		b = append(b, gossh.Marshal(struct{ DER []byte }{cert.Raw})...)
	}
	return binary.BigEndian.AppendUint32(b, 0)
}

// signHost signs the exchange hash in the format RFC 6187 §3 gives algo.
func (s *Server) signHost(algo string, data []byte) ([]byte, error) {
	sigAlgo, format := gossh.KeyAlgoRSASHA256, sigRSA2048SHA256
	if algo == algoX509RSA {
		sigAlgo, format = gossh.KeyAlgoRSA, gossh.KeyAlgoRSA
	}
	sig, err := s.signer.SignWithAlgorithm(rand.Reader, data, sigAlgo)
	if err != nil {
		return nil, err
	}
	sig.Format = format
	return gossh.Marshal(sig), nil
}

// userCertificate parses an x509v3-rsa2048-sha256 key and returns its leaf
// certificate. With ClientCAs set, the chain must verify and the leaf's
// Common Name must be user.
func (s *Server) userCertificate(user string, blob []byte) (*x509.Certificate, error) {
	var k struct {
		Algo string
		N    uint32
		Rest []byte `ssh:"rest"`
	}
	if err := gossh.Unmarshal(blob, &k); err != nil || k.Algo != algoX509RSASHA256 || k.N == 0 || k.N > 8 {
		return nil, errors.New("malformed X.509 public key")
	}
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for i := range k.N {
		var c struct {
			DER  []byte
			Rest []byte `ssh:"rest"`
		}
		if err := gossh.Unmarshal(k.Rest, &c); err != nil {
			return nil, errors.New("malformed X.509 public key")
		}
		cert, err := x509.ParseCertificate(c.DER)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		k.Rest = c.Rest // OCSP responses follow the certificates; they're ignored
	}
	if pub, ok := leaf.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("%s needs an RSA key of at least 2048 bits", algoX509RSASHA256)
	}
	if s.ClientCAs != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: s.ClientCAs, Intermediates: intermediates,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, // Go doesn't know the SSH client EKU
		}); err != nil {
			return nil, err
		}
		if leaf.Subject.CommonName != user {
			return nil, fmt.Errorf("certificate Common Name %q is not the user %q", leaf.Subject.CommonName, user)
		}
	}
	return leaf, nil
}
