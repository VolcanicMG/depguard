// Package sigstore holds the Sigstore trust material depguard pins and the
// offline Rekor transparency-log checks built on it. Stdlib only.
//
// The trust root is the public Sigstore trusted_root.json (Fulcio CAs, Rekor
// log keys, CT log keys), embedded at build time so verification needs no
// network and can't be redirected. It is NOT refreshed via TUF: rotating it
// means replacing trusted_root.json and bumping RootFetched (see docs/SETUP.md).
package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

//go:embed trusted_root.json
var embeddedRoot []byte

// RootFetched is when the embedded trusted_root.json was taken from
// github.com/sigstore/root-signing (targets/trusted_root.json). Bump it with the file.
const RootFetched = "2026-11-28"

// RootSHA256 is the hex sha256 of the embedded trusted_root.json, for `guard status`.
func RootSHA256() string {
	h := sha256.Sum256(embeddedRoot)
	return fmt.Sprintf("%x", h)
}

// window is a validFor range; a zero End is open-ended.
type window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (w window) covers(t time.Time) bool {
	return !t.Before(w.Start) && (w.End.IsZero() || !t.After(w.End))
}

// Log is one transparency log (Rekor or CT) key from the trust root.
type Log struct {
	BaseURL  string
	Key      crypto.PublicKey
	ID       [32]byte // sha256 of the PKIX DER key — what bundles call logId
	ValidFor window
}

// CA is one Fulcio certificate authority: its chain (root last) and validity.
type CA struct {
	URI      string
	Certs    []*x509.Certificate
	ValidFor window
}

// TrustedRoot is the parsed trust material.
type TrustedRoot struct {
	Tlogs  []Log
	CTLogs []Log
	CAs    []CA
}

type rawRoot struct {
	Tlogs                  []rawLog `json:"tlogs"`
	CTLogs                 []rawLog `json:"ctlogs"`
	CertificateAuthorities []struct {
		URI       string `json:"uri"`
		CertChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
		ValidFor window `json:"validFor"`
	} `json:"certificateAuthorities"`
}

type rawLog struct {
	BaseURL   string `json:"baseUrl"`
	PublicKey struct {
		RawBytes string `json:"rawBytes"`
		ValidFor window `json:"validFor"`
	} `json:"publicKey"`
}

var embedded, embeddedErr = ParseTrustedRoot(embeddedRoot)

// Embedded returns the build-time trust root. A parse failure is a build
// defect, surfaced (not panicked) so callers can fail loudly.
func Embedded() (*TrustedRoot, error) { return embedded, embeddedErr }

// ParseTrustedRoot parses a trusted_root.json document. Keys or certs it can't
// parse are an error: a half-loaded trust root would silently skip checks.
func ParseTrustedRoot(doc []byte) (*TrustedRoot, error) {
	var raw rawRoot
	if err := json.Unmarshal(doc, &raw); err != nil {
		return nil, fmt.Errorf("trusted root: %w", err)
	}
	tr := &TrustedRoot{}
	var err error
	if tr.Tlogs, err = parseLogs(raw.Tlogs); err != nil {
		return nil, err
	}
	if tr.CTLogs, err = parseLogs(raw.CTLogs); err != nil {
		return nil, err
	}
	for i, c := range raw.CertificateAuthorities {
		ca := CA{URI: c.URI, ValidFor: c.ValidFor}
		for _, rc := range c.CertChain.Certificates {
			der, err := base64.StdEncoding.DecodeString(rc.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("trusted root: CA %d cert not base64", i)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("trusted root: CA %d: %w", i, err)
			}
			ca.Certs = append(ca.Certs, cert)
		}
		if len(ca.Certs) == 0 {
			return nil, fmt.Errorf("trusted root: CA %d has no certificates", i)
		}
		tr.CAs = append(tr.CAs, ca)
	}
	if len(tr.Tlogs) == 0 || len(tr.CAs) == 0 {
		return nil, fmt.Errorf("trusted root: no tlogs or no certificate authorities")
	}
	return tr, nil
}

func parseLogs(raw []rawLog) ([]Log, error) {
	var out []Log
	for i, l := range raw {
		der, err := base64.StdEncoding.DecodeString(l.PublicKey.RawBytes)
		if err != nil {
			return nil, fmt.Errorf("trusted root: log %d key not base64", i)
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("trusted root: log %d: %w", i, err)
		}
		out = append(out, Log{BaseURL: l.BaseURL, Key: key, ID: sha256.Sum256(der), ValidFor: l.PublicKey.ValidFor})
	}
	return out, nil
}

// tlog finds the Rekor log whose key hashes to id. The ID is recomputed from
// the key, never trusted from the document's own logId field.
func (tr *TrustedRoot) tlog(id []byte) *Log {
	for i := range tr.Tlogs {
		if string(tr.Tlogs[i].ID[:]) == string(id) {
			return &tr.Tlogs[i]
		}
	}
	return nil
}

// Pools returns the Fulcio roots and intermediates of every CA valid at t —
// a CA retired before t can't vouch for a cert used at t.
func (tr *TrustedRoot) Pools(t time.Time) (roots, intermediates *x509.CertPool) {
	roots, intermediates = x509.NewCertPool(), x509.NewCertPool()
	for _, ca := range tr.CAs {
		if !ca.ValidFor.covers(t) {
			continue
		}
		for _, c := range ca.Certs {
			if string(c.RawSubject) == string(c.RawIssuer) {
				roots.AddCert(c)
			} else {
				intermediates.AddCert(c)
			}
		}
	}
	return roots, intermediates
}

// VerifySig checks sig over msg with an ECDSA (hash by curve) or Ed25519 key.
func VerifySig(key crypto.PublicKey, msg, sig []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		var d []byte
		switch k.Curve.Params().BitSize {
		case 256:
			h := sha256.Sum256(msg)
			d = h[:]
		case 384:
			h := sha512.Sum384(msg)
			d = h[:]
		default:
			h := sha512.Sum512(msg)
			d = h[:]
		}
		return ecdsa.VerifyASN1(k, d, sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	}
	return false
}
