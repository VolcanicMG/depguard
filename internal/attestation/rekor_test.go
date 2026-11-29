package attestation

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"depguard/internal/sigstore"
)

// Real npm attestation responses, recorded once (2026-11-28) from
// registry.npmjs.org/-/npm/v1/attestations/<pkg>@<ver> — one per bundle
// version. Tests replay them offline; nothing here touches the network.
var fixtures = []struct {
	file, name, version, integrity, note string
}{
	{"bundle-v0.1-sigstore-1.0.0.json", "sigstore", "1.0.0",
		"sha512-e+qfbn/zf1+rCza/BhIA//Awmf0v1pa5HQS8Xk8iXrn9bgytytVLqYD0P7NSqZ6IELTgq+tcDvLPkQjNHyWLNg==",
		"no inclusion proof (SET only)"},
	{"bundle-v0.2-sigstore-3.0.0.json", "sigstore", "3.0.0",
		"sha512-PHMifhh3EN4loMcHCz6l3v/luzgT3za+9f8subGgeMNjbJjzH4Ij/YoX3Gvu+kaouJRIlVdTHHCREADYf+ZteA==",
		"inclusion proof + checkpoint verified"},
	{"bundle-v0.3-semver-7.7.2.json", "semver", "7.7.2",
		"sha512-RF0Fw+rO5AMf9MAyaRXI4AV0Ulj5lMHqVxxdSgiVbixSCXoEmmX/jk0CuJw4+3SqroYO9VoUh+HcuJivvtJemA==",
		"inclusion proof + checkpoint verified"},
}

func loadFixture(t *testing.T, file string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// slsaTlog returns the SLSA attestation's first tlog entry (mutable in place).
func slsaTlog(doc map[string]any) map[string]any {
	for _, a := range doc["attestations"].([]any) {
		a := a.(map[string]any)
		if strings.Contains(a["predicateType"].(string), "slsa.dev/provenance") {
			vm := a["bundle"].(map[string]any)["verificationMaterial"].(map[string]any)
			return vm["tlogEntries"].([]any)[0].(map[string]any)
		}
	}
	panic("fixture has no SLSA attestation")
}

func slsaVM(doc map[string]any) map[string]any {
	for _, a := range doc["attestations"].([]any) {
		a := a.(map[string]any)
		if strings.Contains(a["predicateType"].(string), "slsa.dev/provenance") {
			return a["bundle"].(map[string]any)["verificationMaterial"].(map[string]any)
		}
	}
	panic("fixture has no SLSA attestation")
}

func serve(t *testing.T, doc any, name, version, integrity string) Result {
	t.Helper()
	body, _ := json.Marshal(doc)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	return verifyOne(srv.Client(), srv.URL, Pkg{Name: name, Version: version, Integrity: integrity})
}

// flipB64 corrupts one byte of a base64 field, keeping it valid base64.
func flipB64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	b[len(b)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

// Every recorded bundle version verifies end to end, Rekor included.
func TestRecordedBundlesVerify(t *testing.T) {
	for _, f := range fixtures {
		r := serve(t, loadFixture(t, f.file), f.name, f.version, f.integrity)
		if r.Status != StatusVerified {
			t.Errorf("%s: status %q (%s), want verified", f.file, r.Status, r.Reason)
			continue
		}
		if !strings.Contains(r.Note, f.note) {
			t.Errorf("%s: note %q, want it to say %q", f.file, r.Note, f.note)
		}
		if r.Source == "" {
			t.Errorf("%s: no source repo surfaced", f.file)
		}
		// The SCT verified: only an unchecked SCT adds an "SCT" note.
		if strings.Contains(r.Note, "SCT") {
			t.Errorf("%s: SCT not verified: %q", f.file, r.Note)
		}
	}
}

// An SCT checked against the wrong issuer key (a different precert) must fail
// as a proven mismatch, and a cert without SCTs is noted, not accused.
func TestSCTMismatch(t *testing.T) {
	tr, _ := trustRoot()
	certs := func(file string) []*x509.Certificate {
		vm := slsaVM(loadFixture(t, file))
		var out []*x509.Certificate
		if c, ok := vm["certificate"].(map[string]any); ok {
			der, _ := base64.StdEncoding.DecodeString(c["rawBytes"].(string))
			cert, _ := x509.ParseCertificate(der)
			return []*x509.Certificate{cert}
		}
		for _, c := range vm["x509CertificateChain"].(map[string]any)["certificates"].([]any) {
			der, _ := base64.StdEncoding.DecodeString(c.(map[string]any)["rawBytes"].(string))
			cert, _ := x509.ParseCertificate(der)
			out = append(out, cert)
		}
		return out
	}
	v01 := certs(fixtures[0].file) // leaf, intermediate, root
	leaf, intermediate, root := v01[0], v01[1], v01[2]
	if ok, note, err := tr.VerifySCT(leaf, intermediate); !ok || err != nil {
		t.Fatalf("genuine SCT: ok=%v note=%q err=%v", ok, note, err)
	}
	if _, _, err := tr.VerifySCT(leaf, root); err == nil || !errors.Is(err, sigstore.ErrMismatch) {
		t.Errorf("wrong issuer key: err=%v, want a proven mismatch", err)
	}
	if ok, note, err := tr.VerifySCT(root, root); ok || err != nil || !strings.Contains(note, "no embedded SCT") {
		t.Errorf("cert without SCT: ok=%v note=%q err=%v", ok, note, err)
	}
}

// Tampering with any Rekor-authenticated field is a PROVEN mismatch → INVALID.
func TestRekorTamperIsInvalid(t *testing.T) {
	v02, v03 := fixtures[1], fixtures[2]
	cases := []struct {
		name   string
		fx     int
		mutate func(e map[string]any)
		want   string
	}{
		{"forged SET", 0, func(e map[string]any) {
			p := e["inclusionPromise"].(map[string]any)
			p["signedEntryTimestamp"] = flipB64(p["signedEntryTimestamp"].(string))
		}, "SET signature"},
		{"integratedTime moved", 2, func(e map[string]any) { e["integratedTime"] = "1747069999" }, "SET signature"},
		{"logIndex moved", 1, func(e map[string]any) { e["logIndex"] = "1" }, "SET signature"},
		{"audit path hash flipped", 1, func(e map[string]any) {
			h := e["inclusionProof"].(map[string]any)["hashes"].([]any)
			h[0] = flipB64(h[0].(string))
		}, "root hash"},
		{"checkpoint signature flipped", 2, func(e map[string]any) {
			cp := e["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
			env := cp["envelope"].(string)
			i := strings.LastIndex(env, " ")
			cp["envelope"] = env[:i+1] + flipB64(strings.TrimSpace(env[i+1:])) + "\n"
		}, "checkpoint not signed"},
		{"checkpoint for another tree", 2, func(e map[string]any) {
			// A genuine signed checkpoint, but for v0.2's tree, not this proof's.
			other := slsaTlog(loadFixture(t, v02.file))["inclusionProof"].(map[string]any)["checkpoint"]
			e["inclusionProof"].(map[string]any)["checkpoint"] = other
		}, "checkpoint does not commit"},
	}
	for _, c := range cases {
		f := fixtures[c.fx]
		doc := loadFixture(t, f.file)
		c.mutate(slsaTlog(doc))
		r := serve(t, doc, f.name, f.version, f.integrity)
		if r.Status != StatusInvalid || !strings.Contains(r.Reason, c.want) {
			t.Errorf("%s: status %q reason %q, want invalid mentioning %q", c.name, r.Status, r.Reason, c.want)
		}
	}

	// Replay: a genuine, correctly signed tlog entry — for a DIFFERENT artifact
	// (semver's) — grafted onto sigstore@3.0.0's bundle must not vouch for it.
	doc := loadFixture(t, v02.file)
	slsaVM(doc)["tlogEntries"] = []any{slsaTlog(loadFixture(t, v03.file))}
	if r := serve(t, doc, v02.name, v02.version, v02.integrity); r.Status != StatusInvalid || !strings.Contains(r.Reason, "different payload") {
		t.Errorf("replayed entry: status %q reason %q, want invalid (different payload)", r.Status, r.Reason)
	}
}

// What Rekor can't check must not turn a green result red (skeptic #7): it
// falls back to the pre-Rekor checks and says so in Note.
func TestRekorCannotCheckFallsBack(t *testing.T) {
	f := fixtures[2]
	cases := []struct {
		name   string
		mutate func(doc map[string]any)
		note   string
	}{
		{"no tlog entries", func(doc map[string]any) { delete(slsaVM(doc), "tlogEntries") }, "no transparency-log entry"},
		{"log not pinned", func(doc map[string]any) {
			slsaTlog(doc)["logId"] = map[string]any{"keyId": base64.StdEncoding.EncodeToString(make([]byte, 32))}
		}, "not in the embedded trust root"},
		{"unknown body kind", func(doc map[string]any) {
			slsaTlog(doc)["kindVersion"] = map[string]any{"kind": "hashedrekord", "version": "0.0.1"}
		}, "not supported"},
		{"neither SET nor proof", func(doc map[string]any) {
			e := slsaTlog(doc)
			delete(e, "inclusionPromise")
			delete(e, "inclusionProof")
		}, "neither a SET nor an inclusion proof"},
		{"proof without SET", func(doc map[string]any) { delete(slsaTlog(doc), "inclusionPromise") }, "integrated time unauthenticated"},
	}
	for _, c := range cases {
		doc := loadFixture(t, f.file)
		c.mutate(doc)
		r := serve(t, doc, f.name, f.version, f.integrity)
		if r.Status != StatusVerified || !strings.Contains(r.Note, c.note) {
			t.Errorf("%s: status %q note %q reason %q, want verified noting %q", c.name, r.Status, r.Note, r.Reason, c.note)
		}
	}
}
