package sigstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TlogEntry is one verificationMaterial.tlogEntries[] item of a Sigstore bundle
// (protobuf-JSON: int64s arrive as strings).
type TlogEntry struct {
	LogIndex string `json:"logIndex"`
	LogID    struct {
		KeyID string `json:"keyId"`
	} `json:"logId"`
	KindVersion struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
	} `json:"kindVersion"`
	IntegratedTime   string `json:"integratedTime"`
	InclusionPromise *struct {
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
	InclusionProof *struct {
		LogIndex   string   `json:"logIndex"`
		RootHash   string   `json:"rootHash"`
		TreeSize   string   `json:"treeSize"`
		Hashes     []string `json:"hashes"`
		Checkpoint struct {
			Envelope string `json:"envelope"`
		} `json:"checkpoint"`
	} `json:"inclusionProof"`
	CanonicalizedBody string `json:"canonicalizedBody"`
}

// Artifact is what a tlog entry must be about: this exact DSSE envelope's
// payload and signature, signed by this exact leaf certificate.
type Artifact struct {
	Payload []byte // raw DSSE payload bytes
	Sig     []byte // raw DSSE signature bytes
	CertDER []byte // leaf certificate DER
}

// Outcome is what a tlog check established. Logged = the full Rekor
// evidence passed on ONE entry: binding + SET (+ inclusion proof when the
// bundle version carries one). Time is the SET-authenticated integrated
// time (zero when there was no valid SET).
type Outcome struct {
	Logged bool
	Time   time.Time
	Note   string
}

// ErrMismatch wraps every proven failure: a signature, proof or binding that
// was checked and is wrong → INVALID.
var ErrMismatch = errors.New("transparency log mismatch")

// ErrMalformed wraps a field we couldn't decode (bad base64, non-canonical
// integer, body not JSON): the check couldn't complete → DEGRADED, not an
// accusation.
var ErrMalformed = errors.New("transparency log entry malformed")

func mismatch(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMismatch, fmt.Sprintf(format, a...))
}

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// VerifyTlog checks a bundle's tlog entries against the trust root, offline.
// Each entry whose logId is a pinned Rekor key (sha256 of it) is judged on its
// own — nothing combines across entries:
//
//  1. its body (own kind/apiVersion, not the bundle's label) must bind to this
//     (payload hash, signature, cert) — no replay
//  2. its SET (inclusionPromise) must be the log's signature over the canonical
//     {body, integratedTime, logID, logIndex}; it authenticates integratedTime
//  3. its RFC 6962 inclusion proof must rebuild the root hash, and the
//     checkpoint (a signed note) must be signed by the log over that root
//
// An entry whose logId doesn't decode or isn't pinned is skipped.
// Verdict across entries: any pinned entry PROVING a mismatch → err wrapping
// ErrMismatch (a bundle carrying a forged entry is tampered). Else the first
// entry that fully verifies → Logged. Else any entry we couldn't decode → err
// wrapping ErrMalformed. Else Logged=false (UNLOGGED); Note says why.
// requireProof is set for bundle versions that always carry a proof (v0.2+).
func (tr *TrustedRoot) VerifyTlog(entries []TlogEntry, a Artifact, requireProof bool) (Outcome, error) {
	if len(entries) == 0 {
		return Outcome{Note: "no transparency-log entry in bundle"}, nil
	}
	var good, first *Outcome
	var bad error
	for i := range entries {
		// A logId that doesn't decode can't be shown to be pinned: unpinned, skipped.
		id, _ := base64.StdEncoding.DecodeString(entries[i].LogID.KeyID)
		log := tr.tlog(id)
		if log == nil {
			continue
		}
		out, err := verifyEntry(entries[i], log, a, requireProof)
		switch {
		case errors.Is(err, ErrMismatch):
			return Outcome{}, err
		case err != nil:
			bad = err
		case out.Logged && good == nil:
			good = &out
		case first == nil:
			first = &out
		}
	}
	switch {
	case good != nil:
		return *good, nil
	case bad != nil:
		return Outcome{}, bad
	case first != nil:
		return *first, nil
	}
	return Outcome{Note: "tlog entry from a log not in the embedded trust root"}, nil
}

// verifyEntry judges one tlog entry from a pinned log.
func verifyEntry(e TlogEntry, log *Log, a Artifact, requireProof bool) (Outcome, error) {
	body, err := base64.StdEncoding.DecodeString(e.CanonicalizedBody)
	if err != nil {
		return Outcome{}, malformed("tlog body not base64")
	}
	known, err := bindBody(body, a)
	if err != nil {
		return Outcome{}, err
	}
	if !known {
		return Outcome{Note: "tlog entry body kind not supported, not bound"}, nil
	}

	var out Outcome
	hasSET := e.InclusionPromise != nil && e.InclusionPromise.SignedEntryTimestamp != ""
	if hasSET {
		t, err := verifySET(e, log)
		if err != nil {
			return Outcome{}, err
		}
		if !log.ValidFor.covers(t) {
			return Outcome{}, mismatch("integrated time %s outside the log key's validity", t.UTC().Format(time.RFC3339))
		}
		out.Time = t
	}
	proven := false
	if e.InclusionProof != nil {
		if proven, err = verifyInclusion(e, body, log); err != nil {
			return Outcome{}, err
		}
	}
	idx := " (log index " + e.LogIndex + ")"
	switch {
	case !hasSET:
		out.Note = "no SET, integrated time unauthenticated" + idx
	case e.InclusionProof != nil && !proven:
		out.Note = "checkpoint carries no signature from a pinned log key" + idx
	case e.InclusionProof == nil && requireProof:
		out.Note = "bundle version carries an inclusion proof, but this one has none" + idx
	case e.InclusionProof == nil:
		out.Logged, out.Note = true, "rekor SET verified, no inclusion proof (SET-only bundle)"+idx
	default:
		out.Logged, out.Note = true, "rekor SET + inclusion proof + checkpoint verified"+idx
	}
	return out, nil
}

// verifySET checks the Signed Entry Timestamp and returns the time it signs.
func verifySET(e TlogEntry, log *Log) (time.Time, error) {
	it, err1 := parseUint(e.IntegratedTime)
	idx, err2 := parseUint(e.LogIndex)
	if err1 != nil || err2 != nil {
		return time.Time{}, malformed("tlog integratedTime/logIndex not canonical integers")
	}
	sig, err := base64.StdEncoding.DecodeString(e.InclusionPromise.SignedEntryTimestamp)
	if err != nil {
		return time.Time{}, malformed("SET not base64")
	}
	// Canonical (RFC 8785) JSON: keys sorted, which this field order already is.
	msg, _ := json.Marshal(struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{e.CanonicalizedBody, int64(it), hex.EncodeToString(log.ID[:]), int64(idx)})
	if !VerifySig(log.Key, msg, sig) {
		return time.Time{}, mismatch("SET signature does not verify against the Rekor key")
	}
	return time.Unix(int64(it), 0), nil
}

// parseUint is a strict decimal: no sign, no leading zero, fits int64 — so
// one bundle string has exactly one canonical number.
func parseUint(s string) (uint64, error) {
	if s == "" || s[0] == '+' || s[0] == '-' || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("not a canonical integer: %q", s)
	}
	return strconv.ParseUint(s, 10, 63)
}

// verifyInclusion checks the RFC 6962 audit path and the signed checkpoint.
// proven=false (no error) means the checkpoint carries no signature line with a
// hint for the pinned key — nothing to check it against, so not an accusation.
func verifyInclusion(e TlogEntry, body []byte, log *Log) (proven bool, err error) {
	p := e.InclusionProof
	idx, err1 := parseUint(p.LogIndex)
	size, err2 := parseUint(p.TreeSize)
	root, err3 := base64.StdEncoding.DecodeString(p.RootHash)
	if err1 != nil || err2 != nil || err3 != nil {
		return false, malformed("inclusion proof fields malformed")
	}
	path := make([][]byte, len(p.Hashes))
	for i, h := range p.Hashes {
		b, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			return false, malformed("inclusion proof hash not base64")
		}
		path[i] = b
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	got, err := rootFromInclusion(idx, size, leaf[:], path)
	if err != nil {
		return false, mismatch("inclusion proof: %v", err)
	}
	if !bytes.Equal(got, root) {
		return false, mismatch("inclusion proof does not rebuild the root hash")
	}
	if p.Checkpoint.Envelope == "" {
		return false, nil
	}
	cpSize, cpRoot, signed, err := verifyCheckpoint(p.Checkpoint.Envelope, log)
	if err != nil || !signed {
		return false, err
	}
	if cpSize != size || !bytes.Equal(cpRoot, root) {
		return false, mismatch("checkpoint does not commit to the proof's tree")
	}
	return true, nil
}

// rootFromInclusion is RFC 9162 §2.1.3.2: rebuild the tree root from a leaf hash.
func rootFromInclusion(index, size uint64, leaf []byte, path [][]byte) ([]byte, error) {
	if index >= size {
		return nil, fmt.Errorf("index %d outside tree of size %d", index, size)
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range path {
		if sn == 0 {
			return nil, fmt.Errorf("audit path too long")
		}
		if fn&1 == 1 || fn == sn {
			r = hashChildren(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = hashChildren(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, fmt.Errorf("audit path too short")
	}
	return r, nil
}

func hashChildren(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// verifyCheckpoint checks a signed note ("origin\nsize\nroot\n[extra]\n\n— name sig\n")
// and returns its tree size and root hash. Each signature is a 4-byte key hint
// then the signature. Only lines whose hint names the pinned key count:
// recognised hint + bad signature = mismatch; no recognised hint = signed=false
// (unknown signers are ignored, never accused).
func verifyCheckpoint(note string, log *Log) (size uint64, root []byte, signed bool, err error) {
	text, sigs, ok := strings.Cut(note, "\n\n")
	if !ok {
		return 0, nil, false, malformed("checkpoint is not a signed note")
	}
	text += "\n"
	lines := strings.Split(text, "\n")
	if len(lines) < 4 {
		return 0, nil, false, malformed("checkpoint body too short")
	}
	size, err = parseUint(lines[1])
	root, err2 := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || err2 != nil {
		return 0, nil, false, malformed("checkpoint size/root malformed")
	}
	u, err := url.Parse(log.BaseURL)
	if err != nil || u.Host == "" {
		return 0, nil, false, nil // no log name to check the note against
	}
	hint := noteKeyHint(u.Host, log)
	recognised := false
	for _, line := range strings.Split(sigs, "\n") {
		rest, ok := strings.CutPrefix(line, "\u2014 ")
		if !ok {
			continue
		}
		name, b64, ok := strings.Cut(rest, " ")
		raw, err := base64.StdEncoding.DecodeString(b64)
		if !ok || err != nil || len(raw) <= 4 || name != u.Host || !bytes.Equal(raw[:4], hint) {
			continue
		}
		recognised = true
		if VerifySig(log.Key, []byte(text), raw[4:]) {
			// Origin is "<log host>[ - <tree id>]"; a genuine signature over
			// another log's origin is still the wrong checkpoint.
			if host, _, _ := strings.Cut(lines[0], " "); host != u.Host {
				return 0, nil, false, mismatch("checkpoint origin %q is not the log %q", lines[0], log.BaseURL)
			}
			return size, root, true, nil
		}
	}
	if recognised {
		return 0, nil, false, mismatch("checkpoint not signed by the Rekor key")
	}
	return 0, nil, false, nil
}

// noteKeyHint is the signed-note key ID for the log: Ed25519 keys use the
// c2sp.org/signed-note form sha256(name || "\n" || 0x01 || key)[:4]; Rekor v1's
// ECDSA key uses logID[:4].
func noteKeyHint(name string, log *Log) []byte {
	if k, ok := log.Key.(ed25519.PublicKey); ok {
		h := sha256.Sum256(append(append([]byte(name+"\n"), 0x01), k...))
		return h[:4]
	}
	return log.ID[:4]
}

type hashValue struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// dsseBody is a Rekor dsse/0.0.1 entry body (the fields we bind).
type dsseBody struct {
	Spec struct {
		PayloadHash hashValue `json:"payloadHash"`
		Signatures  []struct {
			Signature string `json:"signature"`
			Verifier  string `json:"verifier"`
		} `json:"signatures"`
	} `json:"spec"`
}

type intotoSig struct {
	Sig       string `json:"sig"`
	PublicKey string `json:"publicKey"`
}

// intotoBody is a Rekor intoto/0.0.2 entry body (the fields we bind).
type intotoBody struct {
	Spec struct {
		Content struct {
			Envelope struct {
				Signatures []intotoSig `json:"signatures"`
			} `json:"envelope"`
			PayloadHash hashValue `json:"payloadHash"`
		} `json:"content"`
	} `json:"spec"`
}

// bindBody checks the entry body is about this artifact. known=false means a
// body kind (or hash) we don't parse — not an accusation.
func bindBody(body []byte, a Artifact) (known bool, err error) {
	var head struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
	}
	if json.Unmarshal(body, &head) != nil {
		return true, malformed("tlog body is not JSON")
	}
	var ph hashValue
	var sigB64, certB64 string
	switch head.Kind + "/" + head.APIVersion {
	case "dsse/0.0.1":
		var b dsseBody
		if json.Unmarshal(body, &b) != nil || len(b.Spec.Signatures) == 0 {
			return true, malformed("dsse tlog body has no signatures")
		}
		ph, sigB64, certB64 = b.Spec.PayloadHash, b.Spec.Signatures[0].Signature, b.Spec.Signatures[0].Verifier
	case "intoto/0.0.2":
		var b intotoBody
		c := &b.Spec.Content
		if json.Unmarshal(body, &b) != nil || len(c.Envelope.Signatures) == 0 {
			return true, malformed("intoto tlog body has no signatures")
		}
		// intoto 0.0.2 double-encodes the signature: base64 of the base64 string.
		inner, err := base64.StdEncoding.DecodeString(c.Envelope.Signatures[0].Sig)
		if err != nil {
			return true, malformed("intoto tlog signature not base64")
		}
		ph, sigB64, certB64 = c.PayloadHash, string(inner), c.Envelope.Signatures[0].PublicKey
	default:
		return false, nil
	}
	if ph.Algorithm != "sha256" {
		return false, nil
	}
	sum := sha256.Sum256(a.Payload)
	if !strings.EqualFold(ph.Value, hex.EncodeToString(sum[:])) {
		return true, mismatch("tlog entry is for a different payload (replayed entry?)")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return true, malformed("tlog body signature not base64")
	}
	if !bytes.Equal(sig, a.Sig) {
		return true, mismatch("tlog entry records a different signature")
	}
	pemBytes, err := base64.StdEncoding.DecodeString(certB64)
	blk, _ := pem.Decode(pemBytes)
	if err != nil || blk == nil {
		return true, malformed("tlog body certificate not a base64 PEM")
	}
	if !bytes.Equal(blk.Bytes, a.CertDER) {
		return true, mismatch("tlog entry records a different signing certificate")
	}
	return true, nil
}
