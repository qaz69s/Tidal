// tidal-server: Tidal protocol server.
//
//	tidal-server -listen :443 -password PW -acme example.com           (Let's Encrypt, automatic)
//	tidal-server -listen :443 -password PW -cert cert.pem -key key.pem
//	tidal-server -listen :443 -password PW -selfsigned example.com     (no domain; client uses -pin)
package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/qaz69s/Tidal/tunnel"
)

var version = "dev"

func main() {
	listen := flag.String("listen", ":443", "QUIC (UDP) listen address")
	fallback := flag.String("fallback", "", "TCP channel: host:port of an HTTP/1.1 site to serve unauthenticated clients (e.g. 127.0.0.1:80)")
	udpIdle := flag.Duration("udp-idle", 2*time.Minute, "close idle UDP associations after this long")
	maxAssoc := flag.Int("max-assoc", 64, "max UDP associations per connection")
	listenTCP := flag.String("listen-tcp", "", "TCP+TLS fallback listen address (default: same as -listen, \"-\" disables)")
	password := flag.String("password", "", "shared password (or -password-file)")
	passwordFile := flag.String("password-file", "", "read the password from this file (keeps it out of ps)")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS key PEM")
	self := flag.String("selfsigned", "", "use a self-signed cert for this name (kept in -data-dir, reused across restarts)")
	acmeDomain := flag.String("acme", "", "obtain and renew a Let's Encrypt cert for this domain (TLS-ALPN-01: TCP 443 must be reachable)")
	acmeEmail := flag.String("acme-email", "", "contact email for Let's Encrypt (optional)")
	acmeStaging := flag.Bool("acme-staging", false, "use the Let's Encrypt staging CA (testing)")
	dataDir := flag.String("data-dir", ".", "directory for certificates (ACME cache, self-signed cert)")
	padding := flag.String("padding", "", "padding scheme file (anytls syntax); pushed to clients; empty = default")
	cc := flag.String("cc", "bbr", "congestion control for downloads: bbr | cubic | brutal:MBPS (fixed rate, e.g. brutal:500)")
	noPktFEC := flag.Bool("no-pkt-fec", false, "disable packet-level FEC under QUIC (used only by clients that ask for it)")
	fecFloor := flag.Float64("fec-floor", 0.1, "packet FEC: loss % at or below which the server sends no repairs")
	clientParams := flag.String("client-params", "", "pushed to v0.9+ clients on connect, e.g. \"cc=brutal:100;fec.floor=0.5\" (keys: cc, fec.k, fec.flush, fec.min, fec.max, fec.floor)")
	maxdg := flag.Int("maxdg", tunnel.DefaultMaxDG, "max QUIC datagram size")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	startPprof()
	if *showVer {
		println("tidal-server", version)
		return
	}
	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			log.Fatal(err)
		}
		*password = strings.TrimSpace(string(b))
	}
	if *password == "" {
		log.Fatal("-password or -password-file required")
	}
	tc := &tls.Config{}
	var prefetch func()
	switch {
	case *acmeDomain != "":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*acmeDomain),
			Cache:      autocert.DirCache(filepath.Join(*dataDir, "acme")),
			Email:      *acmeEmail,
		}
		if *acmeStaging {
			m.Client = &acme.Client{DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory"}
		}
		tc.GetCertificate = m.GetCertificate
		tc.NextProtos = []string{acme.ALPNProto}
		prefetch = func() {
			if _, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: *acmeDomain}); err != nil {
				log.Printf("acme: %v (will retry on the next handshake)", err)
			} else {
				log.Printf("acme: certificate for %s ready", *acmeDomain)
			}
		}
	case *cert != "":
		c, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{c}
	case *self != "":
		c, err := loadOrCreateSelfSigned(*dataDir, *self)
		if err != nil {
			log.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{c}
		log.Printf("self-signed cert pin (client -pin): %s", tunnel.CertPin(c.Certificate[0]))
	default:
		log.Fatal("need -acme DOMAIN, -cert/-key, or -selfsigned NAME")
	}
	ps := ""
	if *padding != "" {
		b, err := os.ReadFile(*padding)
		if err != nil {
			log.Fatal(err)
		}
		ps = string(b)
	}
	s, err := tunnel.NewServer(tunnel.ServerConfig{Listen: *listen, ListenTCP: *listenTCP, Fallback: *fallback, UDPIdle: *udpIdle, MaxAssoc: *maxAssoc, Password: *password,
		TLS: tc, Padding: ps, MaxDG: *maxdg, CC: *cc, NoPktFEC: *noPktFEC,
		FECLossFloor: *fecFloor, ClientParams: *clientParams})
	if err != nil {
		log.Fatal(err)
	}
	if err := s.Listen(); err != nil {
		log.Fatal(err)
	}
	log.Printf("tidal-server %s listening on udp %s, tcp %v", version, s.Addr(), s.TCPAddr())
	if prefetch != nil {
		if s.TCPAddr() == nil {
			log.Printf("acme: warning: TCP listener disabled; TLS-ALPN-01 needs TCP 443")
		}
		go prefetch()
	}
	log.Fatal(s.Serve())
}

// loadOrCreateSelfSigned keeps the self-signed cert in dir so its pin survives restarts.
func loadOrCreateSelfSigned(dir, name string) (tls.Certificate, error) {
	cp, kp := filepath.Join(dir, "tidal-selfsigned.pem"), filepath.Join(dir, "tidal-selfsigned.key")
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil {
		return c, nil
	}
	c, certPEM, err := tunnel.SelfSigned(name)
	if err != nil {
		return c, err
	}
	kb, err := x509.MarshalECPrivateKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return c, err
	}
	os.MkdirAll(dir, 0700)
	if err := os.WriteFile(cp, certPEM, 0644); err != nil {
		return c, err
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600); err != nil {
		return c, err
	}
	log.Printf("self-signed cert written to %s", cp)
	return c, nil
}
