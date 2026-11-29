package sigstore

import (
	"bytes"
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
// was checked and is wrong. Anything else VerifyTlog reports is "couldn't
// check" (Logged=false), never an accusation.
var ErrMismatch = errors.New("transparency log mismatch")

func mismatch(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMismatch, fmt.Sprintf(format, a...))
}

// VerifyTlog checks a bundle's tlog entries against the trust root, offline:
//
//  1. pick the first entry whose logId is a pinned Rekor key (sha256 of it)
//  2. the entry body (its own kind/apiVersion, not the bundle's label) must
//     bind to this (payload hash, signature, cert) — no replay
//  3. the SET (inclusionPromise) must be the log's signature over the canonical
//     {body, integratedTime, logID, logIndex}; it authenticates integratedTime
//  4. the RFC 6962 inclusion proof must rebuild the root hash, and the
//     checkpoint (a signed note) must be signed by the log over that root
//
// requireProof is set for bundle versions that always carry a proof (v0.2+).
// err (wrapping ErrMismatch) = proven tampering → INVALID. err == nil with
// Logged=false = no usable evidence (no entry, unknown log, unknown body kind,
// no SET, or a required proof missing) → UNLOGGED; Note says why.
func (tr *TrustedRoot) VerifyTlog(entries []TlogEntry, a Artifact, requireProof bool) (Outcome, error) {
	if len(entries) == 0 {
		return Outcome{Note: "no transparency-log entry in bundle"}, nil
	}
	var e *TlogEntry
	var log *Log
	for i := range entries {
		id, err := base64.StdEncoding.DecodeString(entries[i].LogID.KeyID)
		if err != nil {
			return Outcome{}, mismatch("tlog logId not base64")
		}
		if l := tr.tlog(id); l != nil {
			e, log = &entries[i], l
			break
		}
	}
	if e == nil {
		return Outcome{Note: "tlog entry from a log not in the embedded trust root"}, nil
	}
	body, err := base64.StdEncoding.DecodeString(e.CanonicalizedBody)
	if err != nil {
		return Outcome{}, mismatch("tlog body not base64")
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
		t, err := verifySET(*e, log)
		if err != nil {
			return Outcome{}, err
		}
		if !log.ValidFor.covers(t) {
			return Outcome{}, mismatch("integrated time %s outside the log key's validity", t.UTC().Format(time.RFC3339))
		}
		out.Time = t
	}
	if e.InclusionProof != nil {
		if err := verifyInclusion(*e, body, log); err != nil {
			return Outcome{}, err
		}
	}
	idx := " (log index " + e.LogIndex + ")"
	switch {
	case !hasSET:
		out.Note = "no SET, integrated time unauthenticated" + idx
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
		return time.Time{}, mismatch("tlog integratedTime/logIndex not integers")
	}
	sig, err := base64.StdEncoding.DecodeString(e.InclusionPromise.SignedEntryTimestamp)
	if err != nil {
		return time.Time{}, mismatch("SET not base64")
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
func verifyInclusion(e TlogEntry, body []byte, log *Log) error {
	p := e.InclusionProof
	idx, err1 := parseUint(p.LogIndex)
	size, err2 := parseUint(p.TreeSize)
	root, err3 := base64.StdEncoding.DecodeString(p.RootHash)
	if err1 != nil || err2 != nil || err3 != nil {
		return mismatch("inclusion proof fields malformed")
	}
	path := make([][]byte, len(p.Hashes))
	for i, h := range p.Hashes {
		b, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			return mismatch("inclusion proof hash not base64")
		}
		path[i] = b
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	got, err := rootFromInclusion(idx, size, leaf[:], path)
	if err != nil {
		return mismatch("inclusion proof: %v", err)
	}
	if !bytes.Equal(got, root) {
		return mismatch("inclusion proof does not rebuild the root hash")
	}
	if p.Checkpoint.Envelope == "" {
		return mismatch("inclusion proof carries no checkpoint")
	}
	cpSize, cpRoot, err := verifyCheckpoint(p.Checkpoint.Envelope, log)
	if err != nil {
		return err
	}
	if cpSize != size || !bytes.Equal(cpRoot, root) {
		return mismatch("checkpoint does not commit to the proof's tree")
	}
	return nil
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
// followed by the signature; any one verifying against the log key suffices.
func verifyCheckpoint(note string, log *Log) (uint64, []byte, error) {
	text, sigs, ok := strings.Cut(note, "\n\n")
	if !ok {
		return 0, nil, mismatch("checkpoint is not a signed note")
	}
	text += "\n"
	lines := strings.Split(text, "\n")
	if len(lines) < 4 {
		return 0, nil, mismatch("checkpoint body too short")
	}
	// Origin is "<log host> - <tree id>"; it must name the pinned log.
	host, _, _ := strings.Cut(lines[0], " ")
	if u, err := url.Parse(log.BaseURL); err != nil || u.Host == "" || host != u.Host {
		return 0, nil, mismatch("checkpoint origin %q is not the log %q", lines[0], log.BaseURL)
	}
	size, err := parseUint(lines[1])
	root, err2 := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || err2 != nil {
		return 0, nil, mismatch("checkpoint size/root malformed")
	}
	for _, line := range strings.Split(sigs, "\n") {
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			continue
		}
		_, b64, ok := strings.Cut(rest, " ")
		raw, err := base64.StdEncoding.DecodeString(b64)
		// Key hint = logID[:4]; signatures from other keys are ignored.
		if !ok || err != nil || len(raw) <= 4 || !bytes.Equal(raw[:4], log.ID[:4]) {
			continue
		}
		if VerifySig(log.Key, []byte(text), raw[4:]) {
			return size, root, nil
		}
	}
	return 0, nil, mismatch("checkpoint not signed by the Rekor key")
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
		return true, mismatch("tlog body is not JSON")
	}
	var ph hashValue
	var sigB64, certB64 string
	switch head.Kind + "/" + head.APIVersion {
	case "dsse/0.0.1":
		var b dsseBody
		if json.Unmarshal(body, &b) != nil || len(b.Spec.Signatures) == 0 {
			return true, mismatch("dsse tlog body malformed")
		}
		ph, sigB64, certB64 = b.Spec.PayloadHash, b.Spec.Signatures[0].Signature, b.Spec.Signatures[0].Verifier
	case "intoto/0.0.2":
		var b intotoBody
		c := &b.Spec.Content
		if json.Unmarshal(body, &b) != nil || len(c.Envelope.Signatures) == 0 {
			return true, mismatch("intoto tlog body malformed")
		}
		// intoto 0.0.2 double-encodes the signature: base64 of the base64 string.
		inner, err := base64.StdEncoding.DecodeString(c.Envelope.Signatures[0].Sig)
		if err != nil {
			return true, mismatch("intoto tlog signature not base64")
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
	if err != nil || !bytes.Equal(sig, a.Sig) {
		return true, mismatch("tlog entry records a different signature")
	}
	pemBytes, err := base64.StdEncoding.DecodeString(certB64)
	blk, _ := pem.Decode(pemBytes)
	if err != nil || blk == nil || !bytes.Equal(blk.Bytes, a.CertDER) {
		return true, mismatch("tlog entry records a different signing certificate")
	}
	return true, nil
}
