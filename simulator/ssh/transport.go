package ssh

// The transport layer (RFC 4253): version exchange, binary packets with
// AES-GCM (RFC 5647), and ECDH key exchange (RFC 5656 §4, RFC 8731).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

const serverVersion = "SSH-2.0-Simulator-Switch"

var (
	kexAlgos = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"}
	ciphers  = []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}
	// AES-GCM has its own MAC; these are offered but never used.
	macs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"}
)

func (c *conn) exchangeVersions() error {
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", serverVersion); err != nil {
		return err
	}
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "SSH-") {
			c.clientVersion = []byte(strings.TrimRight(line, "\r\n"))
			break
		}
	}
	if !strings.HasPrefix(string(c.clientVersion), "SSH-2.0-") {
		return fmt.Errorf("unsupported client version %q", c.clientVersion)
	}
	return nil
}

type gcmState struct {
	aead cipher.AEAD
	iv   []byte
}

// next increments the invocation counter in the IV's last 8 bytes (RFC 5647 §7.1).
func (g *gcmState) next() {
	binary.BigEndian.PutUint64(g.iv[4:], binary.BigEndian.Uint64(g.iv[4:])+1)
}

func (c *conn) readPacket() ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n < 5 || n > 256<<10 {
		return nil, fmt.Errorf("invalid packet length %d", n)
	}
	overhead := 0
	if c.in != nil {
		overhead = c.in.aead.Overhead()
	}
	buf := make([]byte, int(n)+overhead)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return nil, err
	}
	if c.in != nil {
		var err error
		if buf, err = c.in.aead.Open(buf[:0], c.in.iv, buf, lenBuf[:]); err != nil {
			return nil, err
		}
		c.in.next()
	}
	pad := int(buf[0])
	if pad+2 > len(buf) {
		return nil, errors.New("invalid packet padding")
	}
	return buf[1 : len(buf)-pad], nil
}

func (c *conn) send(payload []byte) error {
	block, lenField := 8, 4 // in plaintext the padding covers the length field too
	if c.out != nil {
		block, lenField = 16, 0
	}
	pad := block - (lenField+1+len(payload))%block
	if pad < 4 {
		pad += block
	}
	n := 1 + len(payload) + pad
	pkt := binary.BigEndian.AppendUint32(make([]byte, 0, 4+n+16), uint32(n))
	pkt = append(append(pkt, byte(pad)), payload...)
	pkt = append(pkt, make([]byte, pad)...)
	rand.Read(pkt[len(pkt)-pad:])
	if c.out != nil {
		pkt = c.out.aead.Seal(pkt[:4], c.out.iv, pkt[4:], pkt[:4])
		c.out.next()
	}
	_, err := c.conn.Write(pkt)
	return err
}

func (c *conn) write(msg any) error { return c.send(gossh.Marshal(msg)) }

// read returns the next message, handling transport messages and re-keying.
func (c *conn) read() ([]byte, error) {
	for {
		p, err := c.readPacket()
		if err != nil {
			return nil, err
		}
		switch {
		case len(p) == 0:
			return nil, errors.New("empty message")
		case p[0] == 1: // disconnect
			return nil, io.EOF
		case p[0] == 2 || p[0] == 3 || p[0] == 4: // ignore, unimplemented, debug
		case p[0] == 20: // KEXINIT: the client re-keys
			if err := c.kex(p); err != nil {
				return nil, err
			}
		default:
			return p, nil
		}
	}
}

type kexInitMsg struct {
	Cookie                  [16]byte `sshtype:"20"`
	KexAlgos                []string
	HostKeyAlgos            []string
	CiphersClientServer     []string
	CiphersServerClient     []string
	MACsClientServer        []string
	MACsServerClient        []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguagesClientServer   []string
	LanguagesServerClient   []string
	FirstKexFollows         bool
	Reserved                uint32
}

func agree(client, server []string) (string, error) {
	for _, a := range client {
		if slices.Contains(server, a) {
			return a, nil
		}
	}
	return "", fmt.Errorf("no common algorithm: client offers %v, server supports %v", client, server)
}

// kex runs a key exchange. clientInit is the client's KEXINIT if it has
// already arrived.
func (c *conn) kex(clientInit []byte) error {
	ours := kexInitMsg{
		KexAlgos: kexAlgos, HostKeyAlgos: hostKeyAlgos,
		CiphersClientServer: ciphers, CiphersServerClient: ciphers,
		MACsClientServer: macs, MACsServerClient: macs,
		CompressionClientServer: []string{"none"}, CompressionServerClient: []string{"none"},
	}
	rand.Read(ours.Cookie[:])
	ourInit := gossh.Marshal(ours)
	if err := c.send(ourInit); err != nil {
		return err
	}
	if clientInit == nil {
		var err error
		if clientInit, err = c.readPacket(); err != nil {
			return err
		}
	}
	var theirs kexInitMsg
	if err := gossh.Unmarshal(clientInit, &theirs); err != nil {
		return err
	}
	var kexAlgo, hostAlgo, cipherIn, cipherOut string
	for _, a := range []struct {
		out            *string
		client, server []string
	}{
		{&kexAlgo, theirs.KexAlgos, kexAlgos},
		{&hostAlgo, theirs.HostKeyAlgos, hostKeyAlgos},
		{&cipherIn, theirs.CiphersClientServer, ciphers},
		{&cipherOut, theirs.CiphersServerClient, ciphers},
		{new(string), theirs.CompressionClientServer, []string{"none"}},
		{new(string), theirs.CompressionServerClient, []string{"none"}},
	} {
		var err error
		if *a.out, err = agree(a.client, a.server); err != nil {
			return err
		}
	}

	p, err := c.readPacket()
	if err != nil {
		return err
	}
	var init struct {
		ClientPub []byte `sshtype:"30"`
	}
	if err := gossh.Unmarshal(p, &init); err != nil {
		return err
	}
	curve := ecdh.X25519()
	if kexAlgo == "ecdh-sha2-nistp256" {
		curve = ecdh.P256()
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	peer, err := curve.NewPublicKey(init.ClientPub)
	if err != nil {
		return err
	}
	secret, err := priv.ECDH(peer)
	if err != nil {
		return err
	}
	k := new(big.Int).SetBytes(secret)
	K := gossh.Marshal(struct{ K *big.Int }{k})
	hostKey := c.srv.hostKey(hostAlgo)
	serverPub := priv.PublicKey().Bytes()
	H := sha256.Sum256(gossh.Marshal(struct {
		VC, VS, IC, IS, KS, QC, QS []byte
		K                          *big.Int
	}{c.clientVersion, []byte(serverVersion), clientInit, ourInit, hostKey, init.ClientPub, serverPub, k}))
	first := c.sessionID == nil
	if first {
		c.sessionID = H[:]
	}
	sig, err := c.srv.signHost(hostAlgo, H[:])
	if err != nil {
		return err
	}
	if err := c.write(struct {
		HostKey   []byte `sshtype:"31"`
		ServerPub []byte
		Signature []byte
	}{hostKey, serverPub, sig}); err != nil {
		return err
	}
	if err := c.send([]byte{21}); err != nil { // NEWKEYS
		return err
	}
	if c.out, err = c.newGCM(cipherOut, K, H[:], 'B', 'D'); err != nil {
		return err
	}
	// RFC 8308: tell the client which algorithms user authentication accepts.
	if first && slices.Contains(theirs.KexAlgos, "ext-info-c") {
		if err := c.write(struct {
			N     uint32 `sshtype:"7"`
			Name  string
			Value string
		}{1, "server-sig-algs", strings.Join(userAuthAlgos, ",")}); err != nil {
			return err
		}
	}
	if p, err = c.readPacket(); err != nil {
		return err
	}
	if len(p) != 1 || p[0] != 21 {
		return errors.New("expected NEWKEYS")
	}
	c.in, err = c.newGCM(cipherIn, K, H[:], 'A', 'C')
	return err
}

// newGCM derives one direction's IV and key (RFC 4253 §7.2). SHA-256 gives
// 32 bytes, enough for either AES key, so no extension rounds are needed.
func (c *conn) newGCM(name string, K, H []byte, ivLetter, keyLetter byte) (*gcmState, error) {
	derive := func(letter byte, n int) []byte {
		h := sha256.New()
		h.Write(K)
		h.Write(H)
		h.Write([]byte{letter})
		h.Write(c.sessionID)
		return h.Sum(nil)[:n]
	}
	keyLen := 16
	if name == "aes256-gcm@openssh.com" {
		keyLen = 32
	}
	block, err := aes.NewCipher(derive(keyLetter, keyLen))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &gcmState{aead: aead, iv: derive(ivLetter, 12)}, nil
}
