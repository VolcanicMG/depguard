package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"depguard/internal/sigstore"
)

// synthOpts bends one thing about an otherwise valid synthetic bundle.
type synthOpts struct {
	logAt       time.Time           // integratedTime the SET signs
	eku         x509.ExtKeyUsage    // leaf EKU (default codeSigning)
	issuer      string              // Fulcio OIDC issuer ext (default GitHub Actions)
	setJSON     func(string) string // rewrites the SET message before signing
	swapBodySig bool                // tlog body records a DIFFERENT valid signature
}

var synthNotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// synthBundle signs a complete, self-consistent v0.1 (SET-only) bundle with
// throwaway keys — the only way to reach cases real recorded data can't (a
// SET-authenticated time outside the cert window, a wrong EKU or issuer).
// Returns the attestation response, the tarball integrity and its trust root.
func synthBundle(t *testing.T, o synthOpts) (map[string]any, string, *sigstore.TrustedRoot) {
	t.Helper()
	if o.eku == 0 {
		o.eku = x509.ExtKeyUsageCodeSigning
	}
	if o.issuer == "" {
		o.issuer = fulcioGitHubIssuer
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: synthNotBefore.AddDate(-1, 0, 0), NotAfter: synthNotBefore.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	san, _ := url.Parse("https://github.com/acme/widget/.github/workflows/publish.yml@refs/heads/main")
	issuerExt, _ := asn1.MarshalWithParams(o.issuer, "utf8")
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: synthNotBefore, NotAfter: synthNotBefore.Add(10 * time.Minute),
		URIs: []*url.URL{san}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{o.eku},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV2, Value: issuerExt}}}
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
	bodySig := sig
	if o.swapBodySig {
		bodySig, _ = ecdsa.SignASN1(rand.Reader, leafKey, h[:]) // valid too, but not the one shipped
	}

	ph := sha256.Sum256(payload)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
		"payloadHash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(ph[:])},
		"signatures":  []any{map[string]string{"signature": base64.StdEncoding.EncodeToString(bodySig), "verifier": base64.StdEncoding.EncodeToString(certPEM)}},
	}})

	logKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	logDER, _ := x509.MarshalPKIXPublicKey(&logKey.PublicKey)
	logID := sha256.Sum256(logDER)
	bodyB64 := base64.StdEncoding.EncodeToString(body)
	setMsg := `{"body":"` + bodyB64 + `","integratedTime":` + strconv.FormatInt(o.logAt.Unix(), 10) +
		`,"logID":"` + hex.EncodeToString(logID[:]) + `","logIndex":7}`
	if o.setJSON != nil {
		setMsg = o.setJSON(setMsg)
	}
	sh := sha256.Sum256([]byte(setMsg))
	set, _ := ecdsa.SignASN1(rand.Reader, logKey, sh[:])

	doc := map[string]any{"attestations": []any{map[string]any{
		"predicateType": "https://slsa.dev/provenance/v1",
		"bundle": map[string]any{
			"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
			"verificationMaterial": map[string]any{
				"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)},
				"tlogEntries": []any{map[string]any{
					"logIndex":          "7",
					"logId":             map[string]string{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
					"kindVersion":       map[string]string{"kind": "dsse", "version": "0.0.1"},
					"integratedTime":    strconv.FormatInt(o.logAt.Unix(), 10),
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

func serveSynth(t *testing.T, o synthOpts, bend func(*sigstore.TrustedRoot)) Result {
	t.Helper()
	doc, integrity, tr := synthBundle(t, o)
	if bend != nil {
		bend(tr)
	}
	withTrustRoot(t, tr)
	return serve(t, doc, "widget", "1.0.0", integrity)
}

var synthInWindow = synthNotBefore.Add(5 * time.Minute)

// R5: the Rekor-authenticated time replaces "trust the cert's NotBefore": a
// cert used a second after it expired (or before it was issued) is INVALID.
func TestIntegratedTimeMustFallInCertWindow(t *testing.T) {
	notAfter := synthNotBefore.Add(10 * time.Minute)
	cases := []struct {
		name string
		at   time.Time
		want Status
	}{
		{"inside the 10-minute window", synthInWindow, StatusVerified},
		{"exactly NotAfter", notAfter, StatusVerified},
		{"NotAfter + 1s", notAfter.Add(time.Second), StatusInvalid},
		{"before issuance", synthNotBefore.Add(-time.Second), StatusInvalid},
	}
	for _, c := range cases {
		r := serveSynth(t, synthOpts{logAt: c.at}, nil)
		if r.Status != c.want {
			t.Errorf("%s: status %q (%s), want %q", c.name, r.Status, r.Reason, c.want)
		}
		if c.want == StatusInvalid && !strings.Contains(r.Reason, "outside the signing cert's validity") {
			t.Errorf("%s: reason %q should name the validity window", c.name, r.Reason)
		}
	}
}

// R5: a logged time in the future (beyond clock skew) is INVALID.
func TestIntegratedTimeInFuture(t *testing.T) {
	prev := now
	now = func() time.Time { return synthNotBefore } // clock 5 min before the log time
	t.Cleanup(func() { now = prev })
	if r := serveSynth(t, synthOpts{logAt: synthNotBefore.Add(9 * time.Minute)}, nil); r.Status != StatusVerified {
		t.Errorf("within skew: status %q (%s), want verified", r.Status, r.Reason)
	}
	now = func() time.Time { return synthNotBefore.Add(-time.Hour) }
	if r := serveSynth(t, synthOpts{logAt: synthInWindow}, nil); r.Status != StatusInvalid || !strings.Contains(r.Reason, "future") {
		t.Errorf("an hour ahead: status %q reason %q, want invalid (future)", r.Status, r.Reason)
	}
}

// Every bent bundle below is a PROVEN mismatch → INVALID.
func TestSyntheticMismatchesAreInvalid(t *testing.T) {
	cases := []struct {
		name string
		o    synthOpts
		bend func(*sigstore.TrustedRoot)
		want string
	}{
		{"retired CA", synthOpts{}, func(tr *sigstore.TrustedRoot) { tr.CAs[0].ValidFor.End = synthInWindow.Add(-time.Hour) }, "cert chain"},
		{"log key outside its validFor", synthOpts{}, func(tr *sigstore.TrustedRoot) { tr.Tlogs[0].ValidFor.Start = synthInWindow.Add(time.Hour) }, "log key's validity"},
		{"SET over whitespace-reserialized JSON (R3)", synthOpts{setJSON: func(s string) string { return strings.ReplaceAll(s, `":`, `": `) }}, nil, "SET signature"},
		{"tlog body records another signature (R2)", synthOpts{swapBodySig: true}, nil, "different signature"},
		{"serverAuth EKU leaf (R6)", synthOpts{eku: x509.ExtKeyUsageServerAuth}, nil, "cert chain"},
		{"non-GitHub OIDC issuer (R6)", synthOpts{issuer: "https://accounts.google.com"}, nil, "issuer"},
	}
	for _, c := range cases {
		c.o.logAt = synthInWindow
		r := serveSynth(t, c.o, c.bend)
		if r.Status != StatusInvalid || !strings.Contains(r.Reason, c.want) {
			t.Errorf("%s: status %q reason %q, want invalid mentioning %q", c.name, r.Status, r.Reason, c.want)
		}
	}
}

// R7: a trust root that won't load makes the result DEGRADED, never a skipped
// check that reads as VERIFIED.
func TestTrustRootFailureIsDegraded(t *testing.T) {
	doc, integrity, _ := synthBundle(t, synthOpts{logAt: synthInWindow})
	prev := trustRoot
	trustRoot = func() (*sigstore.TrustedRoot, error) { return nil, errors.New("bad root") }
	t.Cleanup(func() { trustRoot = prev })
	if r := serve(t, doc, "widget", "1.0.0", integrity); r.Status != StatusDegraded || !strings.Contains(r.Reason, "trust root") {
		t.Errorf("status %q reason %q, want degraded (trust root)", r.Status, r.Reason)
	}
}
