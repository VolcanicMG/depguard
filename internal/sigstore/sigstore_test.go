package sigstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mth is RFC 6962's Merkle Tree Hash, the reference the audit-path check must match.
func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return hashChildren(mth(leaves[:k]), mth(leaves[k:]))
}

// path is RFC 6962's PATH(m, D[n]).
func path(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	if m < k {
		return append(path(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(path(m-k, leaves[k:]), mth(leaves[:k]))
}

// Every leaf of every tree size 1..17 proves in; a wrong index, a short or
// long path, or a flipped hash must not.
func TestRootFromInclusion(t *testing.T) {
	for n := 1; n <= 17; n++ {
		var leaves [][]byte
		for i := 0; i < n; i++ {
			h := sha256.Sum256([]byte{0, byte(i)})
			leaves = append(leaves, h[:])
		}
		root := mth(leaves)
		for m := 0; m < n; m++ {
			p := path(m, leaves)
			got, err := rootFromInclusion(uint64(m), uint64(n), leaves[m], p)
			if err != nil || !bytes.Equal(got, root) {
				t.Fatalf("n=%d m=%d: valid proof rejected (%v)", n, m, err)
			}
			if n > 1 {
				if got, err := rootFromInclusion(uint64((m+1)%n), uint64(n), leaves[m], p); err == nil && bytes.Equal(got, root) {
					t.Errorf("n=%d m=%d: proof accepted at the wrong index", n, m)
				}
				if _, err := rootFromInclusion(uint64(m), uint64(n), leaves[m], append(p, p[0])); err == nil {
					t.Errorf("n=%d m=%d: over-long path accepted", n, m)
				}
				bad := append([][]byte{}, p...)
				bad[0] = bytes.Repeat([]byte{0xff}, 32)
				if got, _ := rootFromInclusion(uint64(m), uint64(n), leaves[m], bad); bytes.Equal(got, root) {
					t.Errorf("n=%d m=%d: flipped hash accepted", n, m)
				}
			}
		}
	}
	if _, err := rootFromInclusion(5, 5, nil, nil); err == nil {
		t.Error("index == size must be rejected")
	}
}

// The embedded root loads, and its log IDs are recomputed from the keys: the
// production Rekor shard's logId is the well-known wNI9atQG….
func TestEmbeddedRoot(t *testing.T) {
	tr, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.CAs) < 2 || len(tr.Tlogs) < 1 {
		t.Fatalf("embedded root: %d CAs, %d tlogs", len(tr.CAs), len(tr.Tlogs))
	}
	if tr.tlog([]byte{0xc0, 0xd2, 0x3d, 0x6a, 0xd4, 0x06, 0x97, 0x3f, 0x95, 0x59, 0xf3, 0xba, 0x2d, 0x1c, 0xa0, 0x1f,
		0x84, 0x14, 0x7d, 0x8f, 0xfc, 0x5b, 0x84, 0x45, 0xc2, 0x24, 0xf9, 0x8b, 0x95, 0x91, 0x80, 0x1d}) == nil {
		t.Error("production Rekor log (wNI9atQG…) not found by recomputed key hash")
	}
	if len(RootSHA256()) != 64 {
		t.Error("RootSHA256 not a hex sha256")
	}
}

// Pools honours CA validFor: the 2021 CA (ended 2022-12-31) is out after it.
func TestPoolsHonourCAWindow(t *testing.T) {
	tr, _ := Embedded()
	count := func(t0 time.Time) int {
		n := 0
		for _, ca := range tr.CAs {
			if ca.ValidFor.covers(t0) {
				n++
			}
		}
		return n
	}
	if a, b := count(time.Date(2022, 6, 1, 0, 0, 0, 0, time.UTC)), count(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)); a != 2 || b != 1 {
		t.Errorf("CAs valid mid-2022 = %d (want 2), mid-2024 = %d (want 1)", a, b)
	}
	if count(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) != 0 {
		t.Error("no CA should be valid before Fulcio existed")
	}
}

// A trust root that can't be fully loaded is an error, never a partial root.
func TestParseTrustedRootFailsClosed(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":    `{`,
		"empty":       `{}`,
		"bad log key": `{"tlogs":[{"publicKey":{"rawBytes":"AAAA"}}],"certificateAuthorities":[]}`,
		"bad CA cert": `{"tlogs":[],"certificateAuthorities":[{"certChain":{"certificates":[{"rawBytes":"AAAA"}]}}]}`,
	} {
		if _, err := ParseTrustedRoot([]byte(doc)); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}

// An unknown body kind is "can't bind" (fall back), not a mismatch.
func TestBindBodyUnknownKind(t *testing.T) {
	known, err := bindBody([]byte(`{"kind":"hashedrekord","apiVersion":"0.0.1"}`), Artifact{})
	if known || err != nil {
		t.Errorf("unknown kind: known=%v err=%v, want false/nil", known, err)
	}
	if _, err := bindBody([]byte(`{"kind":"dsse","apiVersion":"0.0.1","spec":{}}`), Artifact{}); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("malformed dsse body: err=%v, want malformed mismatch", err)
	}
}

// A payload hash algorithm we don't compute is "can't bind", not a mismatch.
func TestBindBodyOtherHashAlgo(t *testing.T) {
	body := `{"kind":"dsse","apiVersion":"0.0.1","spec":{"payloadHash":{"algorithm":"sha384","value":"ab"},"signatures":[{"signature":"","verifier":""}]}}`
	if known, err := bindBody([]byte(body), Artifact{}); known || err != nil {
		t.Errorf("sha384 payload hash: known=%v err=%v, want false/nil", known, err)
	}
}

// edNote signs a signed-note checkpoint with an Ed25519 key under the given
// line name and key hint.
func edNote(origin string, size int, root []byte, name string, hint []byte, key ed25519.PrivateKey) string {
	text := origin + "\n" + strconv.Itoa(size) + "\n" + base64.StdEncoding.EncodeToString(root) + "\n"
	sig := ed25519.Sign(key, []byte(text))
	return text + "\n— " + name + " " + base64.StdEncoding.EncodeToString(append(append([]byte{}, hint...), sig...)) + "\n"
}

// Review #4: Ed25519 (Rekor v2) checkpoints use the signed-note key hint
// sha256(name || "\n" || 0x01 || key)[:4]. Recognised hint + good sig = signed;
// recognised hint + bad sig = mismatch; no recognised hint = not signed, never
// an accusation; a genuine signature over another log's origin = mismatch.
func TestCheckpointEd25519Hints(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	log := &Log{BaseURL: "https://log.example", Key: pub}
	const name = "log.example"
	hint := noteKeyHint(name, log)
	want := sha256.Sum256(append(append([]byte(name+"\n"), 0x01), pub...))
	if !bytes.Equal(hint, want[:4]) {
		t.Fatalf("ed25519 hint = %x, want %x", hint, want[:4])
	}
	root := bytes.Repeat([]byte{7}, 32)

	if size, r, signed, err := verifyCheckpoint(edNote(name, 9, root, name, hint, priv), log); !signed || err != nil || size != 9 || !bytes.Equal(r, root) {
		t.Errorf("genuine: signed=%v err=%v size=%d", signed, err, size)
	}
	if _, _, _, err := verifyCheckpoint(edNote(name, 9, root, name, hint, otherPriv), log); !errors.Is(err, ErrMismatch) {
		t.Errorf("recognised hint, bad sig: err=%v, want mismatch", err)
	}
	if _, _, signed, err := verifyCheckpoint(edNote(name, 9, root, name, []byte{1, 2, 3, 4}, otherPriv), log); signed || err != nil {
		t.Errorf("unrecognised hint: signed=%v err=%v, want false/nil", signed, err)
	}
	if _, _, signed, err := verifyCheckpoint(edNote(name, 9, root, "witness.example", hint, otherPriv), log); signed || err != nil {
		t.Errorf("another signer's line: signed=%v err=%v, want false/nil", signed, err)
	}
	if _, _, _, err := verifyCheckpoint(edNote("evil.example", 9, root, name, hint, priv), log); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "origin") {
		t.Errorf("signed checkpoint for another origin: err=%v, want origin mismatch", err)
	}
}

// A Rekor v2-shaped checkpoint against the REAL pinned v2 (Ed25519) log, signed
// by keys we don't hold (witnesses, or anyone), is never an accusation.
func TestRekorV2CheckpointNeverInvalid(t *testing.T) {
	tr, _ := Embedded()
	var v2 *Log
	for i := range tr.Tlogs {
		if _, ok := tr.Tlogs[i].Key.(ed25519.PublicKey); ok {
			v2 = &tr.Tlogs[i]
		}
	}
	if v2 == nil {
		t.Skip("embedded root has no Ed25519 log")
	}
	_, someone, _ := ed25519.GenerateKey(rand.Reader)
	note := edNote("log2025-1.rekor.sigstore.dev", 5, bytes.Repeat([]byte{1}, 32), "witness.example", []byte{9, 9, 9, 9}, someone)
	if _, _, signed, err := verifyCheckpoint(note, v2); signed || err != nil {
		t.Errorf("v2-shaped checkpoint: signed=%v err=%v, want unsigned and no error", signed, err)
	}
}
