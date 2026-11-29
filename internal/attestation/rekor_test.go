package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
		"no inclusion proof (SET-only bundle)"},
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

func slsaBundle(doc map[string]any) map[string]any {
	for _, a := range doc["attestations"].([]any) {
		a := a.(map[string]any)
		if strings.Contains(a["predicateType"].(string), "slsa.dev/provenance") {
			return a["bundle"].(map[string]any)
		}
	}
	panic("fixture has no SLSA attestation")
}

func slsaVM(doc map[string]any) map[string]any {
	return slsaBundle(doc)["verificationMaterial"].(map[string]any)
}

// slsaTlog returns the SLSA attestation's first tlog entry (mutable in place).
func slsaTlog(doc map[string]any) map[string]any {
	return slsaVM(doc)["tlogEntries"].([]any)[0].(map[string]any)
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

// R1 / Amendment 1: no usable Rekor evidence is UNLOGGED — never VERIFIED,
// never gating, never DEGRADED — so stripping the log can't fake a green.
func TestNoRekorEvidenceIsUnlogged(t *testing.T) {
	v03 := fixtures[2]
	otherKind := base64.StdEncoding.EncodeToString([]byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{}}`))
	cases := []struct {
		name   string
		f      int
		mutate func(doc map[string]any)
		note   string
	}{
		{"no tlog entries", 2, func(doc map[string]any) { delete(slsaVM(doc), "tlogEntries") }, "no transparency-log entry"},
		{"v0.2 bundle stripped of its proof", 1, func(doc map[string]any) { delete(slsaTlog(doc), "inclusionProof") }, "has none"},
		{"v0.3 bundle stripped of its proof", 2, func(doc map[string]any) { delete(slsaTlog(doc), "inclusionProof") }, "has none"},
		{"unknown bundle mediaType", 2, func(doc map[string]any) { slsaBundle(doc)["mediaType"] = "application/vnd.dev.sigstore.bundle.v9+json" }, "unknown bundle mediaType"},
		{"log not pinned (R3)", 2, func(doc map[string]any) {
			slsaTlog(doc)["logId"] = map[string]any{"keyId": base64.StdEncoding.EncodeToString(make([]byte, 32))}
		}, "not in the embedded trust root"},
		{"body of a kind we don't parse (R2)", 2, func(doc map[string]any) { slsaTlog(doc)["canonicalizedBody"] = otherKind }, "not supported"},
		{"no SET", 2, func(doc map[string]any) { delete(slsaTlog(doc), "inclusionPromise") }, "integrated time unauthenticated"},
	}
	for _, c := range cases {
		f := fixtures[c.f]
		doc := loadFixture(t, f.file)
		c.mutate(doc)
		r := serve(t, doc, f.name, f.version, f.integrity)
		if r.Status != StatusUnlogged || !strings.Contains(r.Note, c.note) {
			t.Errorf("%s: status %q note %q reason %q, want unlogged noting %q", c.name, r.Status, r.Note, r.Reason, c.note)
		}
	}
	// R2: the bundle's kindVersion label is ignored; the body decides.
	doc := loadFixture(t, v03.file)
	slsaTlog(doc)["kindVersion"] = map[string]any{"kind": "hashedrekord", "version": "9"}
	if r := serve(t, doc, v03.name, v03.version, v03.integrity); r.Status != StatusVerified {
		t.Errorf("lying kindVersion label: status %q (%s), want verified", r.Status, r.Reason)
	}
}

// R4: checkpoint signed by a key other than the pinned log's, or naming
// another log, is INVALID; an audit path with one hash too many is INVALID.
func TestCheckpointAndProofStrictness(t *testing.T) {
	f := fixtures[2]
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resign := func(env string, key *ecdsa.PrivateKey) string {
		text, _, _ := strings.Cut(env, "\n\n")
		text += "\n"
		h := sha256.Sum256([]byte(text))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
		tr, _ := trustRoot()
		hint := tr.Tlogs[0].ID[:4] // the pinned key's hint, so only the signature is wrong
		return text + "\n\u2014 rekor.sigstore.dev " + base64.StdEncoding.EncodeToString(append(append([]byte{}, hint...), sig...)) + "\n"
	}
	checkpoint := func(e map[string]any) map[string]any {
		return e["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
	}
	cases := []struct {
		name   string
		mutate func(e map[string]any)
		status Status
		want   string // in Reason (invalid/degraded) or Note (unlogged)
	}{
		{"checkpoint signed by another key under the pinned hint", func(e map[string]any) {
			cp := checkpoint(e)
			cp["envelope"] = resign(cp["envelope"].(string), other)
		}, StatusInvalid, "checkpoint not signed"},
		{"checkpoint origin rewritten (signature no longer verifies)", func(e map[string]any) {
			cp := checkpoint(e)
			cp["envelope"] = strings.Replace(cp["envelope"].(string), "rekor.sigstore.dev - ", "rekor.evil.example - ", 1)
		}, StatusInvalid, "checkpoint not signed"},
		{"audit path with an extra hash", func(e map[string]any) {
			p := e["inclusionProof"].(map[string]any)
			h := p["hashes"].([]any)
			p["hashes"] = append(h, h[0])
		}, StatusInvalid, "inclusion proof"},
		// No signature line with a hint for the pinned key: nothing to check
		// the checkpoint against — UNLOGGED, not an accusation.
		{"only an unrecognised key hint", func(e map[string]any) {
			cp := checkpoint(e)
			env := cp["envelope"].(string)
			i := strings.LastIndex(env, " ")
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(env[i+1:]))
			copy(raw[:4], []byte{0, 0, 0, 0})
			cp["envelope"] = env[:i+1] + base64.StdEncoding.EncodeToString(raw) + "\n"
		}, StatusUnlogged, "no signature from a pinned log key"},
		{"no checkpoint", func(e map[string]any) { delete(checkpoint(e), "envelope") }, StatusUnlogged, "no signature from a pinned log key"},
		// Parse failures couldn't complete the check → DEGRADED (lead decision).
		{"logIndex with a leading zero (R3)", func(e map[string]any) { e["logIndex"] = "0" + e["logIndex"].(string) }, StatusDegraded, "not canonical integers"},
		{"SET not base64", func(e map[string]any) { e["inclusionPromise"].(map[string]any)["signedEntryTimestamp"] = "!!" }, StatusDegraded, "SET not base64"},
		{"body not base64", func(e map[string]any) { e["canonicalizedBody"] = "!!" }, StatusDegraded, "body not base64"},
		{"body not JSON", func(e map[string]any) { e["canonicalizedBody"] = base64.StdEncoding.EncodeToString([]byte("{")) }, StatusDegraded, "not JSON"},
		{"proof hash not base64", func(e map[string]any) {
			h := e["inclusionProof"].(map[string]any)["hashes"].([]any)
			h[0] = "!!"
		}, StatusDegraded, "hash not base64"},
		// A logId that doesn't decode can't be shown pinned: skipped like any unpinned entry.
		{"logId not base64", func(e map[string]any) { e["logId"] = map[string]any{"keyId": "!!"} }, StatusUnlogged, "not in the embedded trust root"},
	}
	for _, c := range cases {
		doc := loadFixture(t, f.file)
		c.mutate(slsaTlog(doc))
		r := serve(t, doc, f.name, f.version, f.integrity)
		text := r.Reason
		if c.status == StatusUnlogged {
			text = r.Note
		}
		if r.Status != c.status || !strings.Contains(text, c.want) {
			t.Errorf("%s: status %q reason %q note %q, want %q mentioning %q", c.name, r.Status, r.Reason, r.Note, c.status, c.want)
		}
	}
}

// mutateBody rewrites the JSON inside an entry's canonicalizedBody.
func mutateBody(t *testing.T, e map[string]any, fn func(body map[string]any)) {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(e["canonicalizedBody"].(string))
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	fn(body)
	out, _ := json.Marshal(body)
	e["canonicalizedBody"] = base64.StdEncoding.EncodeToString(out)
}

// otherCertPEM is a real Sigstore cert that is NOT any fixture's leaf (the
// v0.1 bundle's intermediate), as the base64 PEM tlog bodies carry.
func otherCertPEM(t *testing.T) string {
	vm := slsaVM(loadFixture(t, fixtures[0].file))
	der, _ := base64.StdEncoding.DecodeString(vm["x509CertificateChain"].(map[string]any)["certificates"].([]any)[1].(map[string]any)["rawBytes"].(string))
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Review #1: every binding branch of both body kinds, on real bodies → INVALID.
func TestBodyBindingBranches(t *testing.T) {
	v02, v03 := fixtures[1], fixtures[2]
	otherSig := base64.StdEncoding.EncodeToString(make([]byte, 70))
	intoto := func(body map[string]any) map[string]any {
		env := body["spec"].(map[string]any)["content"].(map[string]any)["envelope"].(map[string]any)
		return env["signatures"].([]any)[0].(map[string]any)
	}
	dsse := func(body map[string]any) map[string]any {
		return body["spec"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
	}
	cases := []struct {
		name string
		f    struct{ file, name, version, integrity, note string }
		fn   func(body map[string]any)
		want string
	}{
		{"intoto: different signature", v02, func(b map[string]any) {
			intoto(b)["sig"] = base64.StdEncoding.EncodeToString([]byte(otherSig)) // double-encoded
		}, "different signature"},
		{"intoto: different PEM cert", v02, func(b map[string]any) { intoto(b)["publicKey"] = otherCertPEM(t) }, "different signing certificate"},
		{"intoto: different payload hash", v02, func(b map[string]any) {
			b["spec"].(map[string]any)["content"].(map[string]any)["payloadHash"].(map[string]any)["value"] = strings.Repeat("0", 64)
		}, "different payload"},
		{"dsse: different signature", v03, func(b map[string]any) { dsse(b)["signature"] = otherSig }, "different signature"},
		{"dsse: different verifier cert", v03, func(b map[string]any) { dsse(b)["verifier"] = otherCertPEM(t) }, "different signing certificate"},
	}
	for _, c := range cases {
		doc := loadFixture(t, c.f.file)
		mutateBody(t, slsaTlog(doc), c.fn)
		r := serve(t, doc, c.f.name, c.f.version, c.f.integrity)
		if r.Status != StatusInvalid || !strings.Contains(r.Reason, c.want) {
			t.Errorf("%s: status %q reason %q, want invalid mentioning %q", c.name, r.Status, r.Reason, c.want)
		}
	}
}

// Review #2: each pinned entry is judged alone; a proven mismatch anywhere
// wins, else the first fully-verified entry, else UNLOGGED.
func TestMultipleTlogEntries(t *testing.T) {
	v02, v03 := fixtures[1], fixtures[2]
	good := func() map[string]any { return slsaTlog(loadFixture(t, v03.file)) }
	unpinned := good()
	unpinned["logId"] = map[string]any{"keyId": base64.StdEncoding.EncodeToString(make([]byte, 32))}
	unknownKind := good()
	unknownKind["canonicalizedBody"] = base64.StdEncoding.EncodeToString([]byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{}}`))
	spliced := slsaTlog(loadFixture(t, v02.file)) // genuine, but sigstore@3.0.0's
	malformedEntry := good()
	malformedEntry["canonicalizedBody"] = "!!" // pinned, but undecodable
	badLogID := good()
	badLogID["logId"] = map[string]any{"keyId": "!!"}

	cases := []struct {
		name    string
		entries []any
		want    Status
	}{
		{"unpinned entry before a pinned good one", []any{unpinned, good()}, StatusVerified},
		{"unknown-kind entry before a good one", []any{unknownKind, good()}, StatusVerified},
		{"spliced entry at 0, good one at 1", []any{spliced, good()}, StatusInvalid},
		{"good one at 0, spliced entry at 1", []any{good(), spliced}, StatusInvalid},
		{"only unpinned + unknown-kind", []any{unpinned, unknownKind}, StatusUnlogged},
		{"malformed entry + good one", []any{malformedEntry, good()}, StatusVerified},
		{"malformed entry + mismatched one", []any{malformedEntry, spliced}, StatusInvalid},
		{"only a malformed entry", []any{malformedEntry}, StatusDegraded},
		{"non-base64 logId + good one", []any{badLogID, good()}, StatusVerified},
		{"only a non-base64 logId", []any{badLogID}, StatusUnlogged},
	}
	for _, c := range cases {
		doc := loadFixture(t, v03.file)
		slsaVM(doc)["tlogEntries"] = c.entries
		if r := serve(t, doc, v03.name, v03.version, v03.integrity); r.Status != c.want {
			t.Errorf("%s: status %q (%s%s), want %q", c.name, r.Status, r.Reason, r.Note, c.want)
		}
	}
}

// R8: the package name is path-escaped into the attestation URL, so a hostile
// lockfile name can't walk the path; scoped names keep working.
func TestAttestationURLEscapesName(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.EscapedPath())
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	for _, name := range []string{"@acme/widget", "@x/../../..", ".."} {
		verifyOne(srv.Client(), srv.URL, Pkg{Name: name, Version: "1.0.0", Integrity: "sha512-x"})
	}
	want := []string{
		"/-/npm/v1/attestations/@acme%2Fwidget@1.0.0",
		"/-/npm/v1/attestations/@x%2F..%2F..%2F..@1.0.0",
		"/-/npm/v1/attestations/..@1.0.0",
	}
	for i := range want {
		if i >= len(got) || got[i] != want[i] {
			t.Errorf("request %d path = %q, want %q", i, got, want[i])
		}
	}
}
