package tunnel

import (
	"crypto/tls"
	"errors"
	"net/url"
	"strings"
)

// Link is a parsed share link:
//
//	tidal://PASSWORD@HOST:PORT?sni=NAME&pin=SHA256&mode=auto|quic|tcp&cc=bbr&pktfec=0#NAME
type Link struct {
	Server   string // host:port
	Password string
	SNI      string
	Pin      string // hex SHA-256 of the server certificate (self-signed)
	Mode     string
	CC       string
	PktFEC   bool // default true
	Insecure bool
	Name     string
}

// ParseLink parses a tidal:// link.
func ParseLink(s string) (*Link, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "tidal" {
		return nil, errors.New("tidal: not a tidal:// link")
	}
	if u.Port() == "" {
		return nil, errors.New("tidal: link has no port")
	}
	q := u.Query()
	l := &Link{Server: u.Host, Password: u.User.Username(), SNI: q.Get("sni"), Pin: q.Get("pin"),
		Mode: q.Get("mode"), CC: q.Get("cc"), PktFEC: true, Name: u.Fragment}
	if l.Password == "" {
		return nil, errors.New("tidal: link has no password")
	}
	if v := q.Get("pktfec"); v == "0" || strings.EqualFold(v, "false") {
		l.PktFEC = false
	}
	if v := q.Get("insecure"); v == "1" || strings.EqualFold(v, "true") {
		l.Insecure = true
	}
	return l, nil
}

// ClientConfig builds a client configuration from the link. allowInsecure
// skips certificate checks when the link has no pin.
func (l *Link) ClientConfig(allowInsecure bool) (ClientConfig, error) {
	tc := &tls.Config{InsecureSkipVerify: l.Insecure || allowInsecure}
	if l.Pin != "" {
		v, err := PinVerifier(l.Pin)
		if err != nil {
			return ClientConfig{}, err
		}
		tc.InsecureSkipVerify, tc.VerifyPeerCertificate = true, v
	}
	return ClientConfig{Server: l.Server, Password: l.Password, SNI: l.SNI, TLS: tc,
		Mode: l.Mode, CC: l.CC, PktFEC: l.PktFEC}, nil
}
