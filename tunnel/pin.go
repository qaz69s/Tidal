package tunnel

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
)

// CertPin is the hex SHA-256 of a certificate's DER bytes.
func CertPin(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// PinVerifier returns a VerifyPeerCertificate func accepting only a leaf
// certificate whose SHA-256 matches pin. Use with InsecureSkipVerify=true:
// it replaces CA validation for self-signed servers.
func PinVerifier(pin string) (func([][]byte, [][]*x509.Certificate) error, error) {
	want, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(pin), ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("tidal: pin must be 64 hex chars (sha256 of the server certificate)")
	}
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("tidal: no server certificate")
		}
		h := sha256.Sum256(raw[0])
		if subtle.ConstantTimeCompare(h[:], want) != 1 {
			return errors.New("tidal: server certificate does not match pin")
		}
		return nil
	}, nil
}
