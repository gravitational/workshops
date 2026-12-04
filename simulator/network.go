package main

// The simulated network: Cisco ISE and the switch it manages.

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"simulator/iosxe"
	"simulator/ise"
	"simulator/ssh"
)

func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// newISE returns the simulated ISE, which lists the switch as a network
// device.
func newISE(cfg Config) *ise.Server {
	return ise.New(ise.Config{
		ClientCAFile: cfg.ISEClientCA,
		AdminUsers:   cfg.ISEAdminUsers,
		Devices: []ise.Device{{
			Name:        cfg.ISEDeviceName,
			Description: "Simulated Catalyst access switch",
			Profile:     "Cisco",
			Groups:      cfg.ISEDeviceGroups,
			Address:     deviceAddress(cfg.ISEDeviceAddress),
		}},
	})
}

// deviceAddress returns a function reporting the switch's IPv4 address:
// spec, an IP or a hostname resolved each time, or else this host's first
// non-loopback IPv4 address, which in Docker is the container's.
func deviceAddress(spec string) func() string {
	return func() string {
		if spec != "" {
			if ip := net.ParseIP(spec); ip != nil {
				return ip.String()
			}
			ips, err := net.LookupIP(spec)
			for _, ip := range ips {
				if ip.To4() != nil {
					return ip.String()
				}
			}
			log.Printf("ise: can't resolve ISE_DEVICE_ADDRESS %q to an IPv4 address (%v); using this host's", spec, err)
		}
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
				return ipnet.IP.String()
			}
		}
		return "127.0.0.1"
	}
}

// newSwitch returns the simulated network switch: an SSH server whose
// configuration comes from its IOS XE command line. Until a server
// trustpoint is configured, its X.509 host certificate is issued fresh from
// the simulator CA on each start. Password logins are checked by ISE, as
// with TACACS+, then against SWITCH_PASSWORD.
func newSwitch(cfg Config, iseServer *ise.Server) (*ssh.Server, error) {
	caKey, caCert, err := loadOrCreateKeyPair(cfg.DataDir, "ca", caCertTemplate())
	if err != nil {
		return nil, err
	}
	// The switch's own key, like IOS XE's self-signed key: stable, so SSH
	// clients that remember it keep trusting it.
	key, _, err := loadOrCreateKeyPair(cfg.DataDir, "switch", &x509.Certificate{
		Subject:  pkix.Name{CommonName: "TP-self-signed", Organization: []string{"Simulator"}},
		KeyUsage: x509.KeyUsageDigitalSignature,
	})
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:       big.NewInt(time.Now().UnixNano()),
		Subject:            pkix.Name{CommonName: cfg.SwitchHostname, Organization: []string{"Simulator"}},
		DNSNames:           []string{cfg.SwitchHostname},
		IPAddresses:        []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().AddDate(1, 0, 0),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 22}}, // id-kp-secureShellServer
	}, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	var clientCAs []*x509.Certificate
	if cfg.SwitchClientCA != "" {
		pemBytes, err := os.ReadFile(cfg.SwitchClientCA)
		if err != nil {
			return nil, err
		}
		if clientCAs, err = parseCertificates(pemBytes); err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.SwitchClientCA, err)
		}
		if len(clientCAs) == 0 {
			return nil, fmt.Errorf("%s contains no certificates", cfg.SwitchClientCA)
		}
	}
	device, err := iosxe.New(iosxe.Config{
		Hostname:         cfg.ISEDeviceName,
		HostKey:          key,
		StartupConfig:    filepath.Join(cfg.DataDir, "switch-startup-config.json"),
		X509Key:          key,
		X509Certificates: []*x509.Certificate{cert, caCert},
		ClientCAs:        clientCAs,
	})
	if err != nil {
		return nil, err
	}

	// iseLogins are the ISE authorizations of password logins, for command
	// authorization in the sessions they start.
	var iseLogins sync.Map // user name -> *ise.Login
	return &ssh.Server{
		HostKey:  key,
		Settings: device.SSHSettings,
		Password: func(user, password string) (int, bool) {
			if login, err := iseServer.DeviceAdminLogin(device.Hostname(), user, password); err == nil {
				iseLogins.Store(user, login)
				return login.Privilege, true
			}
			iseLogins.Delete(user)
			if cfg.SwitchPassword != "" && password == cfg.SwitchPassword {
				return 15, true
			}
			return 0, false
		},
		Shell: func(sess ssh.Session) ssh.Shell {
			var authorize iosxe.Authorizer
			if v, ok := iseLogins.Load(sess.User); ok && sess.Identity == "password" {
				login := v.(*ise.Login)
				authorize = func(command string) bool { return iseServer.AuthorizeCommand(login, command) }
			}
			return device.Shell(sess, authorize)
		},
	}, nil
}

func parseCertificates(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			return certs, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
}
