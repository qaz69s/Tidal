// tidal-client: SOCKS5 (TCP+UDP) in, Tidal over QUIC out.
//
//	tidal-client -server example.com:443 -password PW -socks 127.0.0.1:1080
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"tidal/proto"
	"tidal/tunnel"
)

var version = "dev"

// applyURI parses tidal://PASSWORD@HOST:PORT?sni=NAME&pin=HEX
func applyURI(s string, server, password, sni, pin *string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	*server = u.Host
	*password = u.User.Username()
	q := u.Query()
	if v := q.Get("sni"); v != "" {
		*sni = v
	}
	if v := q.Get("pin"); v != "" {
		*pin = v
	}
	return nil
}

func main() {
	server := flag.String("server", "", "server host:port (required)")
	serverTCP := flag.String("server-tcp", "", "TCP fallback host:port (default: same as -server)")
	fp := flag.String("fingerprint", "chrome", "TCP channel TLS fingerprint: chrome|firefox|safari|go")
	mode := flag.String("mode", "auto", "transport: auto (QUIC, fall back to TCP) | quic | tcp")
	sni := flag.String("sni", "", "TLS server name (default: server host)")
	password := flag.String("password", "", "shared password (required)")
	socks := flag.String("socks", "127.0.0.1:1080", "SOCKS5 listen address")
	ca := flag.String("ca", "", "trust this CA/cert PEM (e.g. tidal-selfsigned.pem)")
	pin := flag.String("pin", "", "accept only the server cert with this SHA-256 (printed by tidal-server -selfsigned)")
	showVer := flag.Bool("version", false, "print version and exit")
	insecure := flag.Bool("insecure", false, "skip certificate verification (testing only)")
	k := flag.Int("fec-k", proto.DefaultFEC.KMax, "FEC: max source packets per block (1-128)")
	r := flag.Int("fec-repair", proto.DefaultFEC.RepairPct, "FEC: repair percentage (0 disables)")
	ad := flag.Bool("fec-adaptive", false, "FEC: adapt repair % to measured loss (server must be v0.4+; a v0.3 server would use 100%)")
	fl := flag.Int("fec-flush", int(proto.DefaultFEC.Flush/time.Millisecond), "FEC: block flush ms")
	padding := flag.String("padding", "", "initial padding scheme file (the server pushes its own on connect)")
	cc := flag.String("cc", "bbr", "congestion control for uploads: bbr | cubic | brutal:MBPS")
	pktFEC := flag.Bool("pkt-fec", true, "packet-level FEC under QUIC: rebuild lost QUIC packets instead of retransmitting (needs server v0.8+)")
	maxdg := flag.Int("maxdg", tunnel.DefaultMaxDG, "max QUIC datagram size")
	flag.Parse()
	startPprof()
	if *showVer {
		println("tidal-client", version)
		return
	}
	if strings.HasPrefix(*server, "tidal://") {
		if err := applyURI(*server, server, password, sni, pin); err != nil {
			log.Fatal(err)
		}
	}
	if *server == "" || *password == "" {
		log.Fatal("-server and -password required")
	}
	tc := &tls.Config{InsecureSkipVerify: *insecure}
	if *pin != "" {
		v, err := tunnel.PinVerifier(*pin)
		if err != nil {
			log.Fatal(err)
		}
		tc.InsecureSkipVerify, tc.VerifyPeerCertificate = true, v
	}
	if *ca != "" {
		b, err := os.ReadFile(*ca)
		if err != nil {
			log.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(b)
		tc.RootCAs = pool
	}
	ps := ""
	if *padding != "" {
		b, err := os.ReadFile(*padding)
		if err != nil {
			log.Fatal(err)
		}
		ps = string(b)
	}
	cli, err := tunnel.NewClient(tunnel.ClientConfig{Server: *server, ServerTCP: *serverTCP, Mode: *mode, Fingerprint: *fp, SNI: *sni, Password: *password, TLS: tc, Padding: ps,
		FEC: proto.FECConfig{KMax: *k, RepairPct: *r, Adaptive: *ad, Flush: time.Duration(*fl) * time.Millisecond}, MaxDG: *maxdg, CC: *cc, PktFEC: *pktFEC})
	if err != nil {
		log.Fatal(err)
	}
	s := &tunnel.SOCKS5{Client: cli}
	if err := s.Listen(*socks); err != nil {
		log.Fatal(err)
	}
	log.Printf("tidal-client SOCKS5 on %s -> %s (mode %s)", s.Addr(), *server, *mode)
	log.Fatal(s.Serve())
}
