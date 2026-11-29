package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"depguard/internal/sigstore"
)

// synthBundle signs a complete, self-consistent bundle with throwaway keys —
// the only way to get a SET-authenticated time OUTSIDE the cert window, which
// real recorded data can't produce. Returns the attestation response, the
// tarball integrity and the trust root that vouches for it.
func synthBundle(t *testing.T, logAt time.Time) (map[string]any, string, *sigstore.TrustedRoot) {
	t.Helper()
	notBefore := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: notBefore.AddDate(-1, 0, 0), NotAfter: notBefore.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	san, _ := url.Parse("https://github.com/acme/widget/.github/workflows/publish.yml@refs/heads/main")
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		URIs: []*url.URL{san}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)

	tarball := sha512.Sum512([]byte("widget-1.0.0.tgz"))
	payload, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "pkg:npm/widget@1.0.0", "digest": map[string]string{"sha512": hex.EncodeToString(tarball[:])}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate":     map[string]any{"buildDefinition": map[string]any{"externalParameters": map[string]any{"workflow": map[string]any{"repository": "https://github.com/acme/widget"}}}},
	})
	const ptype = "application/vnd.in-toto+json"
	h := sha256.Sum256(paeEncode(ptype, payload))
	sig, _ := ecdsa.SignASN1(rand.Reader, leafKey, h[:])

	ph := sha256.Sum256(payload)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
		"payloadHash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(ph[:])},
		"signatures":  []any{map[string]string{"signature": base64.StdEncoding.EncodeToString(sig), "verifier": base64.StdEncoding.EncodeToString(certPEM)}},
	}})

	logKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	logDER, _ := x509.MarshalPKIXPublicKey(&logKey.PublicKey)
	logID := sha256.Sum256(logDER)
	bodyB64 := base64.StdEncoding.EncodeToString(body)
	setMsg := `{"body":"` + bodyB64 + `","integratedTime":` + strconv.FormatInt(logAt.Unix(), 10) +
		`,"logID":"` + hex.EncodeToString(logID[:]) + `","logIndex":7}`
	sh := sha256.Sum256([]byte(setMsg))
	set, _ := ecdsa.SignASN1(rand.Reader, logKey, sh[:])

	doc := map[string]any{"attestations": []any{map[string]any{
		"predicateType": "https://slsa.dev/provenance/v1",
		"bundle": map[string]any{
			"verificationMaterial": map[string]any{
				"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)},
				"tlogEntries": []any{map[string]any{
					"logIndex":          "7",
					"logId":             map[string]string{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
					"kindVersion":       map[string]string{"kind": "dsse", "version": "0.0.1"},
					"integratedTime":    strconv.FormatInt(logAt.Unix(), 10),
					"inclusionPromise":  map[string]string{"signedEntryTimestamp": base64.StdEncoding.EncodeToString(set)},
					"canonicalizedBody": bodyB64,
				}},
			},
			"dsseEnvelope": map[string]any{
				"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": ptype,
				"signatures": []any{map[string]string{"sig": base64.StdEncoding.EncodeToString(sig)}},
			},
		},
	}}}
	tr := &sigstore.TrustedRoot{
		Tlogs: []sigstore.Log{{Key: &logKey.PublicKey, ID: logID}},
		CAs:   []sigstore.CA{{Certs: []*x509.Certificate{ca}}},
	}
	return doc, "sha512-" + base64.StdEncoding.EncodeToString(tarball[:]), tr
}

func withTrustRoot(t *testing.T, tr *sigstore.TrustedRoot) {
	prev := trustRoot
	trustRoot = func() (*sigstore.TrustedRoot, error) { return tr, nil }
	t.Cleanup(func() { trustRoot = prev })
}

// The Rekor-authenticated time replaces "trust the cert's NotBefore": a cert
// used after it expired (or before it was issued) is INVALID.
func TestIntegratedTimeMustFallInCertWindow(t *testing.T) {
	inWindow := time.Date(2025, 1, 1, 0, 5, 0, 0, time.UTC)
	cases := []struct {
		name string
		at   time.Time
		want Status
	}{
		{"logged inside the 10-minute window", inWindow, StatusVerified},
		{"logged an hour after expiry", inWindow.Add(time.Hour), StatusInvalid},
		{"logged before issuance", inWindow.Add(-time.Hour), StatusInvalid},
	}
	for _, c := range cases {
		doc, integrity, tr := synthBundle(t, c.at)
		withTrustRoot(t, tr)
		r := serve(t, doc, "widget", "1.0.0", integrity)
		if r.Status != c.want {
			t.Errorf("%s: status %q (%s), want %q", c.name, r.Status, r.Reason, c.want)
		}
		if c.want == StatusInvalid && !strings.Contains(r.Reason, "outside the signing cert's validity") {
			t.Errorf("%s: reason %q should name the validity window", c.name, r.Reason)
		}
	}
}

// A CA whose validFor ended before the logged time can't vouch for the cert.
func TestRetiredCAIsNotTrusted(t *testing.T) {
	at := time.Date(2025, 1, 1, 0, 5, 0, 0, time.UTC)
	doc, integrity, tr := synthBundle(t, at)
	tr.CAs[0].ValidFor.End = at.Add(-time.Hour)
	withTrustRoot(t, tr)
	if r := serve(t, doc, "widget", "1.0.0", integrity); r.Status != StatusInvalid || !strings.Contains(r.Reason, "cert chain") {
		t.Errorf("retired CA: status %q reason %q, want invalid cert chain", r.Status, r.Reason)
	}
}
