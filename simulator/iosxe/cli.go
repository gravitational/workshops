package iosxe

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"simulator/ssh"
)

// mode is a CLI mode, shown in the prompt.
type mode string

const (
	modeExec          mode = ""
	modeConfig        mode = "config"
	modeTrustpoint    mode = "ca-trustpoint"
	modeChain         mode = "config-cert-chain"
	modeCertHex       mode = "config-pubkey"
	modeProfile       mode = "ssh-server-cert-profile"
	modeProfileServer mode = "ssh-server-cert-profile-server"
	modeProfileUser   mode = "ssh-server-cert-profile-user"
)

// Authorizer authorizes a session's commands, as TACACS+ command
// authorization does.
type Authorizer func(command string) bool

// session is one user's command line.
type session struct {
	d         *Device
	sess      ssh.Session
	authorize Authorizer

	mode mode
	// trustpoint is the trustpoint being configured in the trustpoint,
	// chain and certificate modes.
	trustpoint string
	// hex collects a certificate typed in certificate mode.
	hex       strings.Builder
	hexCA     bool
	hexSerial string
	// question, if set, takes the answer to a [yes/no] question.
	question func(yes bool) string
}

// Shell returns the command line for an SSH session. authorize, if not
// nil, is asked about every command.
func (d *Device) Shell(sess ssh.Session, authorize Authorizer) ssh.Shell {
	s := &session{d: d, sess: sess, authorize: authorize}
	return ssh.Shell{
		Banner: fmt.Sprintf("\nSimulator IOS XE Software, Version 17.12.04 (SimOS)\n"+
			"Logged in as %s with %s, privilege level %d.\n\n", sess.User, sess.Identity, sess.Privilege),
		Prompt: s.prompt,
		Run:    s.run,
	}
}

func (s *session) prompt() string {
	if s.question != nil {
		return ""
	}
	p := s.d.Hostname()
	if s.mode != modeExec {
		p += "(" + string(s.mode) + ")"
	}
	if s.sess.Privilege < 15 {
		return p + ">"
	}
	return p + "#"
}

// invalid is IOS's answer to input it can't parse, with a caret under the
// first word it didn't recognize.
func (s *session) invalid(line string, word int) string {
	pos := indexOfField(line, word)
	return strings.Repeat(" ", len(s.prompt())+pos) + "^\n% Invalid input detected at '^' marker.\n\n"
}

// indexOfField returns where field n of line starts.
func indexOfField(line string, n int) int {
	inField, count := false, -1
	for i, r := range line {
		if r == ' ' || r == '\t' {
			inField = false
			continue
		}
		if !inField {
			inField, count = true, count+1
			if count == n {
				return i
			}
		}
	}
	return len(line)
}

const incomplete = "% Incomplete command.\n\n"

func (s *session) run(line string) (string, bool) {
	if q := s.question; q != nil {
		s.question = nil
		answer := strings.ToLower(strings.TrimSpace(line))
		// IOS ends the question's line once it's answered, echo or not.
		return "\n" + q(answer == "y" || answer == "yes"), false
	}
	words := strings.Fields(line)
	if s.mode == modeCertHex {
		return s.certHex(words), false
	}
	if len(words) == 0 || strings.HasPrefix(words[0], "!") {
		return "", false
	}
	if s.authorize != nil && !s.authorize(strings.Join(words, " ")) {
		return "Command authorization failed.\n\n", false
	}
	switch s.mode {
	case modeExec:
		return s.exec(line, words)
	}
	// Every configuration mode.
	switch {
	case match(words, "end"):
		s.mode = modeExec
		return "", false
	case match(words, "do"):
		if len(words) == 1 {
			return incomplete, false
		}
		out, _ := s.exec(line, words[1:])
		return out, false
	}
	var out string
	switch s.mode {
	case modeConfig:
		out = s.config(line, words)
	case modeTrustpoint:
		out = s.trustpointMode(line, words)
	case modeChain:
		out = s.chainMode(line, words)
	case modeProfile:
		out = s.profileMode(line, words)
	case modeProfileServer, modeProfileUser:
		out = s.profileSectionMode(line, words)
	}
	return out, false
}

// match reports whether words start with the keywords, each of which may
// be abbreviated.
func match(words []string, keywords ...string) bool {
	if len(words) < len(keywords) {
		return false
	}
	for i, k := range keywords {
		if words[i] == "" || !strings.HasPrefix(k, strings.ToLower(words[i])) {
			return false
		}
	}
	return true
}

// exec runs a privileged EXEC (or, below privilege 15, user EXEC) command.
func (s *session) exec(line string, words []string) (string, bool) {
	privileged := s.sess.Privilege >= 15
	switch {
	case match(words, "exit"), match(words, "logout"), match(words, "quit"):
		return "", true
	case match(words, "terminal"):
		return "", false
	case match(words, "show", "privilege"):
		return fmt.Sprintf("Current privilege level is %d\n", s.sess.Privilege), false
	case match(words, "show", "version"):
		return s.showVersion(), false
	case match(words, "enable"):
		if privileged {
			return "", false
		}
		return "% Error in authentication.\n\n", false
	case !privileged:
		return s.invalid(line, 0), false
	case match(words, "show", "running-config"), match(words, "show", "startup-config"):
		return s.showRunningConfig(), false
	case match(words, "show", "ip", "ssh"):
		return s.showIPSSH(), false
	case match(words, "show", "crypto", "key", "mypubkey", "rsa"):
		name := ""
		if len(words) > 5 {
			name = words[5]
		}
		return s.showKeys(name), false
	case match(words, "show", "crypto", "pki", "trustpoints"):
		return s.showTrustpoints(), false
	case match(words, "show"):
		return s.invalid(line, 1), false
	case match(words, "configure", "terminal"):
		s.mode = modeConfig
		return "Enter configuration commands, one per line.  End with CNTL/Z.\n", false
	case match(words, "write", "memory"), match(words, "copy", "running-config", "startup-config"):
		return s.writeMemory(), false
	case match(words, "crypto", "key", "generate", "rsa"):
		// IOS XE 17.11.1a and later accept this in EXEC mode.
		return s.generateKey(line, words), false
	}
	return s.invalid(line, 0), false
}

func (s *session) writeMemory() string {
	s.d.mu.Lock()
	err := s.d.writeMemory()
	s.d.mu.Unlock()
	if err != nil {
		return fmt.Sprintf("Building configuration...\n%% Error writing startup-config: %v\n\n", err)
	}
	return "Building configuration...\n[OK]\n"
}

// config runs a global configuration command.
func (s *session) config(line string, words []string) string {
	d := s.d
	switch {
	case match(words, "exit"):
		s.mode = modeExec
		return ""
	case match(words, "hostname"):
		if len(words) != 2 {
			return incomplete
		}
		d.change(func(c *runningConfig) { c.Hostname = words[1] })
		return ""
	case match(words, "crypto", "pki", "trustpoint"):
		if len(words) != 4 {
			return incomplete
		}
		d.change(func(c *runningConfig) {
			if c.Trustpoints[words[3]] == nil {
				c.Trustpoints[words[3]] = &trustpoint{}
			}
		})
		s.mode, s.trustpoint = modeTrustpoint, words[3]
		return ""
	case match(words, "no", "crypto", "pki", "trustpoint"):
		if len(words) != 5 {
			return incomplete
		}
		return s.removeTrustpoint(words[4])
	case match(words, "crypto", "pki", "certificate", "chain"):
		if len(words) != 5 {
			return incomplete
		}
		var found bool
		d.change(func(c *runningConfig) {
			if tp := c.Trustpoints[words[4]]; tp != nil {
				found = true
				if tp.Chain == nil {
					tp.Chain = []*chainCertificate{}
				}
			}
		})
		if !found {
			return fmt.Sprintf("%% Error: trustpoint %s not found\n\n", words[4])
		}
		s.mode, s.trustpoint = modeChain, words[4]
		return ""
	case match(words, "crypto", "key", "generate", "rsa"):
		return s.generateKey(line, words)
	case match(words, "crypto", "key", "zeroize", "rsa"):
		if len(words) != 5 {
			return incomplete
		}
		return s.zeroizeKey(words[4])
	case match(words, "ip", "ssh", "server", "certificate", "profile"):
		s.mode = modeProfile
		return ""
	case match(words, "ip", "ssh", "server", "algorithm", "hostkey"):
		return s.setAlgorithms(line, words, 5, hostKeyAlgorithms, func(c *runningConfig, a []string) { c.HostKeyAlgorithms = a })
	case match(words, "ip", "ssh", "server", "algorithm", "publickey"):
		return s.setAlgorithms(line, words, 5, publicKeyAlgorithms, func(c *runningConfig, a []string) { c.PublicKeyAlgorithms = a })
	case match(words, "no", "ip", "ssh", "server", "algorithm", "hostkey"):
		d.change(func(c *runningConfig) { c.HostKeyAlgorithms = nil })
		return ""
	case match(words, "no", "ip", "ssh", "server", "algorithm", "publickey"):
		d.change(func(c *runningConfig) { c.PublicKeyAlgorithms = nil })
		return ""
	}
	return s.invalid(line, 0)
}

// change applies f to the running configuration.
func (d *Device) change(f func(*runningConfig)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d.running)
	d.changed = time.Now()
}

func (s *session) setAlgorithms(line string, words []string, first int, supported []string, set func(*runningConfig, []string)) string {
	if len(words) <= first {
		return incomplete
	}
	var algorithms []string
	for i, a := range words[first:] {
		if !slices.Contains(supported, a) {
			return s.invalid(line, first+i)
		}
		if !slices.Contains(algorithms, a) {
			algorithms = append(algorithms, a)
		}
	}
	s.d.change(func(c *runningConfig) { set(c, algorithms) })
	return ""
}

func (s *session) removeTrustpoint(name string) string {
	s.d.mu.Lock()
	tp, inUse := s.d.running.Trustpoints[name], s.d.running.inUse(name)
	s.d.mu.Unlock()
	switch {
	case tp == nil:
		return fmt.Sprintf("%% Error: trustpoint %s not found\n\n", name)
	case inUse:
		return fmt.Sprintf("%% Error: trustpoint %s is in use by the ip ssh server certificate profile\n\n", name)
	}
	remove := func() {
		s.d.change(func(c *runningConfig) { delete(c.Trustpoints, name) })
	}
	if len(tp.Chain) == 0 {
		remove()
		return ""
	}
	s.question = func(yes bool) string {
		if !yes {
			return ""
		}
		remove()
		return "% Be sure to ask the CA administrator to revoke your certificates.\n"
	}
	return "% Removing an enrolled trustpoint will destroy all certificates\n received from the related Certificate Authority.\n\nAre you sure you want to do this? [yes/no]: "
}

// generateKey runs "crypto key generate rsa general-keys label NAME
// modulus BITS".
func (s *session) generateKey(line string, words []string) string {
	var label string
	bits := 0
	for i := 4; i < len(words); i++ {
		switch {
		case match(words[i:], "general-keys"):
		case match(words[i:], "label") && i+1 < len(words):
			label = words[i+1]
			i++
		case match(words[i:], "modulus") && i+1 < len(words):
			n, err := strconv.Atoi(words[i+1])
			if err != nil || n < 2048 || n > 4096 {
				return s.invalid(line, i+1)
			}
			bits = n
			i++
		default:
			return s.invalid(line, i)
		}
	}
	if label == "" {
		label = s.d.Hostname() + ".simulator"
	}
	if bits == 0 {
		return "% You must specify the modulus with \"modulus <bits>\".\n\n"
	}
	generate := func() string {
		start := time.Now()
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return fmt.Sprintf("%% Error generating keys: %v\n\n", err)
		}
		s.d.change(func(c *runningConfig) { c.Keys[label] = &keyPair{Key: key, Generated: time.Now()} })
		return fmt.Sprintf("%% Generating %d bit RSA keys, keys will be non-exportable...\n[OK] (elapsed time was %d seconds)\n", bits, int(time.Since(start).Seconds()))
	}
	intro := fmt.Sprintf("The name for the keys will be: %s\n\n%% The key modulus size is %d bits\n", label, bits)
	s.d.mu.Lock()
	_, exists := s.d.running.Keys[label]
	s.d.mu.Unlock()
	if !exists {
		return intro + generate()
	}
	s.question = func(yes bool) string {
		if !yes {
			return ""
		}
		return intro + generate()
	}
	return fmt.Sprintf("%% You already have RSA keys defined named %s.\n%% Do you really want to replace them? [yes/no]: ", label)
}

func (s *session) zeroizeKey(name string) string {
	s.d.mu.Lock()
	_, exists := s.d.running.Keys[name]
	s.d.mu.Unlock()
	if !exists {
		return fmt.Sprintf("%% RSA keypair %s is not present.\n", name)
	}
	s.question = func(yes bool) string {
		if !yes {
			return ""
		}
		s.d.change(func(c *runningConfig) { delete(c.Keys, name) })
		return ""
	}
	return fmt.Sprintf("%% Keys to be removed are named '%s'.\n%% All router certs issued using these keys will also be removed.\nDo you really want to remove these keys? [yes/no]: ", name)
}

// trustpointSettings are the trustpoint settings the simulator accepts.
var trustpointSettings = []string{"rsakeypair", "revocation-check", "enrollment", "authorization", "subject-name", "usage"}

func (s *session) trustpointMode(line string, words []string) string {
	switch {
	case match(words, "exit"):
		s.mode = modeConfig
		return ""
	case match(words, "no") && len(words) > 1:
		s.d.change(func(c *runningConfig) {
			tp := c.Trustpoints[s.trustpoint]
			tp.Settings = slices.DeleteFunc(tp.Settings, func(setting string) bool {
				k, _, _ := cutWord(setting)
				return match([]string{words[1]}, k)
			})
		})
		return ""
	}
	i := slices.IndexFunc(trustpointSettings, func(k string) bool { return match(words, k) })
	if i < 0 {
		return s.invalid(line, 0)
	}
	if len(words) < 2 {
		return incomplete
	}
	keyword := trustpointSettings[i]
	setting := keyword + " " + strings.Join(words[1:], " ")
	s.d.change(func(c *runningConfig) {
		tp := c.Trustpoints[s.trustpoint]
		tp.Settings = slices.DeleteFunc(tp.Settings, func(old string) bool {
			k, _, _ := cutWord(old)
			return k == keyword
		})
		tp.Settings = append(tp.Settings, setting)
	})
	return ""
}

func (s *session) chainMode(line string, words []string) string {
	switch {
	case match(words, "exit"):
		s.mode = modeConfig
		return ""
	case match(words, "no", "certificate"):
		if len(words) != 3 {
			return incomplete
		}
		s.d.change(func(c *runningConfig) {
			tp := c.Trustpoints[s.trustpoint]
			tp.Chain = slices.DeleteFunc(tp.Chain, func(cc *chainCertificate) bool { return strings.EqualFold(cc.Serial, words[2]) })
		})
		return ""
	case match(words, "certificate"):
		ca := len(words) == 3 && match(words[1:], "ca")
		if len(words) != 2 && !ca {
			return incomplete
		}
		s.mode, s.hexCA, s.hexSerial = modeCertHex, ca, words[len(words)-1]
		s.hex.Reset()
		return ""
	}
	return s.invalid(line, 0)
}

// certHex collects the hex lines of a certificate until "quit".
func (s *session) certHex(words []string) string {
	if len(words) == 1 && strings.EqualFold(words[0], "quit") {
		s.mode = modeChain
		return s.addCertificate()
	}
	for _, w := range words {
		if strings.Trim(w, "0123456789abcdefABCDEF") != "" {
			s.mode = modeChain
			return "% Invalid hex data in certificate.\n\n"
		}
		s.hex.WriteString(w)
	}
	return ""
}

func (s *session) addCertificate() string {
	der, err := hex.DecodeString(s.hex.String())
	if err != nil {
		return "% Error: invalid hex data in certificate.\n\n"
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Sprintf("%% Error: the certificate could not be parsed: %v\n\n", err)
	}
	var out string
	s.d.change(func(c *runningConfig) {
		tp := c.Trustpoints[s.trustpoint]
		if !s.hexCA {
			kp := c.Keys[tp.keyName()]
			ca := tp.caCertificate()
			switch {
			case kp == nil:
				out = "% Error in saving certificate: status = FAIL\n% The trustpoint has no RSA key pair.\n\n"
				return
			case !kp.Key.PublicKey.Equal(cert.PublicKey):
				out = "% Error in saving certificate: status = FAIL\n% The certificate's public key doesn't match the trustpoint's key pair.\n\n"
				return
			case ca == nil:
				out = "% Error in saving certificate: status = FAIL\n% Install the CA certificate first.\n\n"
				return
			case cert.CheckSignatureFrom(ca) != nil:
				out = "% Error in saving certificate: status = FAIL\n% The certificate isn't signed by the trustpoint's CA.\n\n"
				return
			}
		}
		tp.Chain = slices.DeleteFunc(tp.Chain, func(cc *chainCertificate) bool {
			return cc.CA == s.hexCA && (strings.EqualFold(cc.Serial, s.hexSerial) || !s.hexCA)
		})
		tp.Chain = append(tp.Chain, &chainCertificate{CA: s.hexCA, Serial: strings.ToUpper(s.hexSerial), Certificate: cert})
	})
	return out
}

func (s *session) profileMode(line string, words []string) string {
	switch {
	case match(words, "exit"):
		s.mode = modeConfig
	case match(words, "server"):
		s.mode = modeProfileServer
	case match(words, "user"):
		s.mode = modeProfileUser
	default:
		return s.invalid(line, 0)
	}
	return ""
}

func (s *session) profileSectionMode(line string, words []string) string {
	server := s.mode == modeProfileServer
	usage := "verify"
	if server {
		usage = "sign"
	}
	switch {
	case match(words, "exit"):
		s.mode = modeProfile
		return ""
	case match(words, "no", "trustpoint", usage):
		name := ""
		if len(words) > 3 {
			name = words[3]
		}
		s.d.change(func(c *runningConfig) {
			if server {
				if name == "" || c.ServerSign == name {
					c.ServerSign = ""
				}
			} else {
				c.UserVerify = slices.DeleteFunc(c.UserVerify, func(n string) bool { return name == "" || n == name })
			}
		})
		return ""
	case match(words, "trustpoint", usage):
		if len(words) != 3 {
			return incomplete
		}
		name := words[2]
		var out string
		s.d.change(func(c *runningConfig) {
			if c.Trustpoints[name] == nil {
				out = fmt.Sprintf("%% Error: trustpoint %s not found\n\n", name)
				return
			}
			if server {
				c.ServerSign = name
			} else if !slices.Contains(c.UserVerify, name) {
				c.UserVerify = append(c.UserVerify, name)
			}
		})
		return out
	}
	return s.invalid(line, 0)
}

// cutWord splits s at its first space.
func cutWord(s string) (first, rest string, ok bool) {
	return strings.Cut(strings.TrimSpace(s), " ")
}
