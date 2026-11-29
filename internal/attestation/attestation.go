// Package attestation verifies npm build-provenance attestations (Sigstore).
//
// What this adds over internal/provenance: that package verifies npm's registry
// ECDSA signature — proof the registry served what the PUBLISHER signed. This
// verifies the SLSA build provenance — proof the tarball was BUILT from a
// specific source repo by a specific CI workflow, the one link neither the
// integrity hash nor the registry signature establishes. npm serves these at
// <registry>/-/npm/v1/attestations/<name>@<version> as Sigstore bundles
// (a DSSE envelope wrapping an in-toto SLSA statement, signed by a short-lived
// Fulcio-issued certificate).
//
// Zero-dep, stdlib crypto only (the guard must not be attackable through its
// own supply chain). We verify, in order:
//
//  1. the DSSE signature over the in-toto payload, against the bundle's leaf cert
//  2. the Rekor tlog entry (internal/sigstore), offline from the bundle: it must
//     record THIS payload + signature + cert (no replayed entry), its SET must
//     be signed by a pinned Rekor key, and its inclusion proof + checkpoint
//     must verify when present
//  3. that the log's integrated time falls inside the leaf cert's validity
//  4. that the leaf cert chains to a pinned Fulcio CA valid at that time, and
//     its embedded SCT (when from a pinned CT log) verifies
//  5. that the statement's subject digest equals the installed tarball's hash
//     (binds the attestation to the artifact we actually have)
//  6. that the leaf cert's identity (SAN URI) belongs to the SOURCE REPO the
//     statement claims — without this, any Fulcio-issued identity could
//     self-attest provenance naming someone else's repo and verify green
//
// and then surface the attested source repo + builder identity.
//
// Rekor steps only say INVALID when they PROVE a mismatch. Missing evidence
// (no tlog entry, a v0.2+ bundle without its inclusion proof, an unknown
// bundle version, a log or body kind we don't pin/parse, no SET) makes an
// otherwise-good result UNLOGGED: never VERIFIED, never gating, never DEGRADED,
// so stripping the log can't fake a green and can't turn a repo red.
//
// HONEST LIMITS: no TUF — the
// trust root (Fulcio + Rekor keys) is the embedded internal/sigstore
// trusted_root.json, rotated by hand if Sigstore rotates. Inclusion is checked
// against the checkpoint IN the bundle; nothing contacts Rekor, so a log that
// shows different checkpoints to different clients (split view) isn't caught.
package attestation

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"depguard/internal/sigstore"
)

// Status is the verdict for one package's provenance attestation.
type Status string

const (
	// StatusNone: no attestation published for this version — a CLEAN 404 or an
	// empty attestations list (common — most packages aren't built with
	// provenance yet). Not a failure.
	StatusNone Status = "none"
	// StatusVerified: signature + cert chain + digest binding all checked out.
	StatusVerified Status = "verified"
	// StatusInvalid: an attestation exists but failed verification — a tamper
	// signal the caller should treat as gating.
	StatusInvalid Status = "invalid"
	// StatusDegraded: verification could not COMPLETE — a network error, a
	// non-404 HTTP status, or an unparseable response. Distinct from None (which
	// is a clean "nothing published") so a transient or hostile failure to fetch
	// isn't silently read as "no attestation". Fails OPEN: never gates, but is
	// surfaced so the human knows a check didn't run.
	StatusDegraded Status = "degraded"
	// StatusUnlogged: the signature, chain and bindings verified, but there is
	// no transparency-log evidence for it (no tlog entry, a v0.2+ bundle without
	// an inclusion proof, an unknown bundle version, a log or body kind we don't
	// pin/parse, no SET). Informational: never gates, never counts as Degraded,
	// never shown as Verified (contract Amendment 1, R1).
	StatusUnlogged Status = "unlogged"
)

// fulcioGitHubIssuer is the OIDC issuer of GitHub Actions-minted Fulcio certs.
const fulcioGitHubIssuer = "https://token.actions.githubusercontent.com"

// skew bounds how far in the future a logged time may be (clock drift).
const skew = 10 * time.Minute

// now is the clock for the future-time check; a var so tests can pin it.
var now = time.Now

// Result is the provenance outcome for one installed package.
type Result struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  Status `json:"status"`
	Source  string `json:"source,omitempty"`  // attested source repo, when verified
	Builder string `json:"builder,omitempty"` // attesting CI identity (cert SAN), when verified
	Reason  string `json:"reason,omitempty"`  // why it's invalid/degraded, when StatusInvalid/StatusDegraded
	Note    string `json:"note,omitempty"`    // what the transparency-log check did/couldn't do, when verified
}

// trustRoot is the Sigstore trust material (Fulcio CAs + Rekor keys) — the
// embedded pinned trusted_root.json. A var so tests can swap in a synthetic root.
var trustRoot = sigstore.Embedded

// ── bundle / statement shapes ────────────────────────────────────────────────

type rawCert struct {
	RawBytes string `json:"rawBytes"` // base64 DER
}
type bundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate          rawCert `json:"certificate"`
		X509CertificateChain struct {
			Certificates []rawCert `json:"certificates"`
		} `json:"x509CertificateChain"`
		TlogEntries []sigstore.TlogEntry `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope struct {
		Payload     string `json:"payload"`     // base64 in-toto statement
		PayloadType string `json:"payloadType"` // e.g. application/vnd.in-toto+json
		Signatures  []struct {
			Sig string `json:"sig"` // base64 ASN.1-DER ECDSA signature
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}
type attResponse struct {
	Attestations []struct {
		PredicateType string `json:"predicateType"`
		Bundle        bundle `json:"bundle"`
	} `json:"attestations"`
}

// inTotoStatement is the subset of the SLSA statement we read.
type inTotoStatement struct {
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// Check fetches and verifies provenance for each package whose Integrity is
// known (the tarball hash we bind to). internal packages are skipped: a package
// declared to come from a PRIVATE registry has no public attestation to fetch,
// so asking is pure noise. Network/parse failures fail OPEN per package (StatusDegraded, never
// gating) so a registry blip never blocks a commit — but the caller can tell a
// failed fetch (Degraded) from a clean "nothing published" (None) and from a
// real tamper signal (StatusInvalid). progress, if non-nil,
// is called once per package (incl. skips) with (done, total) for liveness on
// a large tree — one registry fetch per package makes this the slow check.
func Check(client *http.Client, registry string, pkgs []Pkg, internal func(string) bool, progress func(done, total int)) []Result {
	reg := strings.TrimSuffix(registry, "/")
	var out []Result
	for i, p := range pkgs {
		if progress != nil {
			progress(i+1, len(pkgs))
		}
		if internal != nil && internal(p.Name) {
			continue
		}
		if p.Integrity == "" {
			continue // nothing to bind a subject digest to
		}
		out = append(out, verifyOne(client, reg, p))
	}
	return out
}

// Pkg is the minimal package identity Check needs (decoupled from lockfile.Pkg
// so this package imports nothing from the rest of the tree).
type Pkg struct {
	Name      string
	Version   string
	Integrity string // SRI "sha512-<base64>"
}

func verifyOne(client *http.Client, reg string, p Pkg) Result {
	r := Result{Name: p.Name, Version: p.Version, Status: StatusNone}
	// Escape: a lockfile name like "@x/../../.." must not walk the URL path.
	endpoint := reg + "/-/npm/v1/attestations/" + url.PathEscape(p.Name) + "@" + url.PathEscape(p.Version)
	resp, err := client.Get(endpoint)
	if err != nil {
		return degraded(r, "attestation fetch failed: "+err.Error()) // transient/hostile, not "none"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return r // clean 404 → no attestation published
	}
	if resp.StatusCode != http.StatusOK {
		return degraded(r, fmt.Sprintf("attestations endpoint returned HTTP %d", resp.StatusCode))
	}
	var doc attResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAttestationBytes)).Decode(&doc); err != nil {
		return degraded(r, "attestation response unparseable: "+err.Error())
	}
	if len(doc.Attestations) == 0 {
		return r // 200 with an empty list → genuinely none published
	}

	// Prefer the SLSA provenance attestation; fall back to the first one.
	att := doc.Attestations[0]
	for _, a := range doc.Attestations {
		if strings.Contains(a.PredicateType, "slsa.dev/provenance") {
			att = a
			break
		}
	}
	b := att.Bundle

	// Parse the leaf certificate.
	leaf, chain, err := parseCerts(b)
	if err != nil {
		return invalid(r, "certificate: "+err.Error())
	}
	// 1. Verify the DSSE signature over the payload with the leaf's key.
	payload, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil {
		return invalid(r, "payload not base64")
	}
	if len(b.DSSEEnvelope.Signatures) == 0 {
		return invalid(r, "no DSSE signature")
	}
	sig, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Signatures[0].Sig)
	if err != nil {
		return invalid(r, "signature not base64")
	}
	if err := verifyDSSE(leaf, b.DSSEEnvelope.PayloadType, payload, sig); err != nil {
		return invalid(r, "DSSE signature: "+err.Error())
	}
	// 2. Rekor: the tlog entry must bind to THIS envelope + cert, and its SET
	// authenticates when the signature was logged.
	trust, err := trustRoot()
	if err != nil {
		return degraded(r, "embedded trust root unusable: "+err.Error())
	}
	version, known := bundleVersion(b.MediaType)
	tl, err := trust.VerifyTlog(b.VerificationMaterial.TlogEntries, sigstore.Artifact{Payload: payload, Sig: sig, CertDER: leaf.Raw}, version >= 2)
	if errors.Is(err, sigstore.ErrMalformed) {
		return degraded(r, err.Error()) // couldn't decode it: not a proven mismatch
	}
	if err != nil {
		return invalid(r, err.Error())
	}
	if !known {
		tl.Logged, tl.Note = false, fmt.Sprintf("unknown bundle mediaType %q", b.MediaType)
	}
	// 3. The cert must have been valid when the log saw it. Without an
	// authenticated time we fall back to the cert's own NotBefore (UNLOGGED).
	at := tl.Time
	if at.IsZero() {
		at = leaf.NotBefore
	} else if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return invalid(r, fmt.Sprintf("logged at %s, outside the signing cert's validity window", at.UTC().Format(time.RFC3339)))
	} else if at.After(now().Add(skew)) {
		return invalid(r, fmt.Sprintf("logged at %s, in the future", at.UTC().Format(time.RFC3339)))
	}
	// 4. Verify the cert chains to a pinned Fulcio CA valid at that time.
	issuer, err := verifyChain(trust, leaf, chain, at)
	if err != nil {
		return invalid(r, "cert chain: "+err.Error())
	}
	// The cert must carry a pinned CT log's SCT, when it carries any we can check.
	sctOK, sctNote, err := trust.VerifySCT(leaf, issuer)
	if err != nil {
		return invalid(r, err.Error())
	}
	var stmt inTotoStatement
	if json.Unmarshal(payload, &stmt) != nil {
		return invalid(r, "in-toto statement unparseable")
	}
	// 5-6. Bind the statement to the artifact AND the signer to the claimed source.
	st, reason := bindStatement(stmt, p.Integrity, builderIdentity(leaf), fulcioIssuer(leaf))
	if st == StatusInvalid {
		return invalid(r, reason)
	}
	r.Status, r.Reason = st, reason
	if st == StatusVerified {
		if !tl.Logged {
			r.Status = StatusUnlogged
		}
		r.Note = tl.Note
		if !sctOK {
			r.Note += "; " + sctNote
		}
	}
	r.Source = sourceRepo(stmt)
	r.Builder = builderIdentity(leaf)
	return r
}

// bindStatement is verification steps 5-6, split out so the decision is
// testable without manufacturing a Fulcio-chaining certificate:
//
//   - the statement's subject digest must equal the installed tarball's hash
//     (mismatch = tamper = INVALID)
//   - the signing identity must belong to the source repo the statement claims
//     — otherwise any Fulcio-issued identity could self-attest provenance
//     naming someone else's repo (mismatch = impersonation = INVALID)
//
// Identity binding only works for GitHub-sourced provenance. npm also carries
// attestations from other forges (GitLab CI); those are reported NONE with a
// reason — "we couldn't bind this", NOT "this is tampered". Calling a
// legitimate GitLab-built package INVALID would block commits on a false
// tamper signal, so that case fails OPEN like the layer's other degradations.
//
// A GitHub SAN only binds when the cert's Fulcio OIDC issuer is GitHub Actions:
// a github.com URI minted by any other issuer is not GitHub's word (INVALID).
func bindStatement(stmt inTotoStatement, integrity, identity, issuer string) (Status, string) {
	if err := bindDigest(stmt, integrity); err != nil {
		return StatusInvalid, err.Error()
	}
	claimed := githubRepoPath(sourceRepo(stmt))
	if claimed == "" {
		return StatusNone, "provenance from an unsupported forge — not identity-bound"
	}
	if signer := githubRepoPath(identity); signer != claimed {
		return StatusInvalid, fmt.Sprintf("signer %q does not match claimed source repo %q", identity, claimed)
	}
	if issuer != fulcioGitHubIssuer {
		return StatusInvalid, fmt.Sprintf("cert OIDC issuer %q is not GitHub Actions", issuer)
	}
	return StatusVerified, ""
}

// Fulcio OIDC issuer extensions: v2 (DER UTF8String) and the legacy v1 (raw bytes).
var oidIssuerV2, oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}

// fulcioIssuer returns the OIDC issuer Fulcio recorded in the cert, or "".
func fulcioIssuer(leaf *x509.Certificate) string {
	v1 := ""
	for _, e := range leaf.Extensions {
		switch {
		case e.Id.Equal(oidIssuerV2):
			var s string
			if _, err := asn1.UnmarshalWithParams(e.Value, &s, "utf8"); err == nil {
				return s
			}
		case e.Id.Equal(oidIssuerV1):
			v1 = string(e.Value)
		}
	}
	return v1
}

// bundleVersion maps a Sigstore bundle mediaType to its minor version (1 = v0.1,
// 2 = v0.2, 3 = v0.3+); known=false for anything else.
func bundleVersion(mediaType string) (int, bool) {
	switch {
	case mediaType == "application/vnd.dev.sigstore.bundle+json;version=0.1":
		return 1, true
	case mediaType == "application/vnd.dev.sigstore.bundle+json;version=0.2":
		return 2, true
	case strings.HasPrefix(mediaType, "application/vnd.dev.sigstore.bundle.v0.3"):
		return 3, true
	}
	return 0, false
}

// githubRepoPath reduces a GitHub URL or identity to "owner/repo" (lowercased),
// or "" when it names no GitHub repo. Tolerates the shapes SLSA predicates and
// Fulcio SANs use: "owner/repo", "https://github.com/owner/repo",
// "git+https://github.com/owner/repo.git@refs/tags/v1", and a workflow-ref SAN.
//
// The host is taken from a real URL PARSE, never a substring search: a SAN like
// https://evil.example/github.com/expressjs/express/x.yml must not reduce to
// expressjs/express and bind to someone else's provenance.
func githubRepoPath(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Host, "github.com") {
			return "" // another forge, or unparseable — not bindable by this rule
		}
		// Only the schemes Fulcio SANs and SLSA source URIs actually use.
		switch strings.ToLower(u.Scheme) {
		case "https", "git+https":
		default:
			return ""
		}
		s = strings.TrimPrefix(u.Path, "/")
	} else {
		// A scheme-less URI may still lead with the host; bare "owner/repo"
		// passes through untouched.
		s = strings.TrimPrefix(s, "github.com/")
	}
	s = strings.ToLower(s)
	parts := strings.SplitN(s, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	// Strip any "@ref"/"#ref" the URI form appends, then a ".git" suffix.
	repo := parts[1]
	if i := strings.IndexAny(repo, "@#"); i >= 0 {
		repo = repo[:i]
	}
	repo = strings.TrimSuffix(repo, ".git")
	if repo == "" {
		return ""
	}
	return parts[0] + "/" + repo
}

// maxAttestationBytes caps bytes read from the attestations endpoint. Bundles
// are KB-sized; the cap only bounds a hostile response.
var maxAttestationBytes int64 = 8 << 20 // 8 MiB

func invalid(r Result, reason string) Result {
	r.Status, r.Reason = StatusInvalid, reason
	return r
}

// degraded marks a result as "verification couldn't complete" — fail-open, never
// gates, but distinct from a clean None so the failure stays visible.
func degraded(r Result, reason string) Result {
	r.Status, r.Reason = StatusDegraded, reason
	return r
}

// parseCerts returns the leaf cert and any intermediates from the bundle,
// supporting both the single-certificate and certificate-chain bundle shapes.
func parseCerts(b bundle) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	var ders []string
	if b.VerificationMaterial.Certificate.RawBytes != "" {
		ders = append(ders, b.VerificationMaterial.Certificate.RawBytes)
	}
	for _, c := range b.VerificationMaterial.X509CertificateChain.Certificates {
		ders = append(ders, c.RawBytes)
	}
	if len(ders) == 0 {
		return nil, nil, fmt.Errorf("no certificate in bundle")
	}
	for i, d := range ders {
		raw, derr := base64.StdEncoding.DecodeString(d)
		if derr != nil {
			return nil, nil, fmt.Errorf("cert %d not base64", i)
		}
		c, cerr := x509.ParseCertificate(raw)
		if cerr != nil {
			return nil, nil, cerr
		}
		if i == 0 {
			leaf = c
		} else {
			chain = append(chain, c)
		}
	}
	return leaf, chain, nil
}

// verifyDSSE checks a DSSE signature over the PAE-encoded payload with the
// leaf's key (ECDSA hashed by curve, or Ed25519).
func verifyDSSE(leaf *x509.Certificate, payloadType string, payload, sig []byte) error {
	if !sigstore.VerifySig(leaf.PublicKey, paeEncode(payloadType, payload), sig) {
		return fmt.Errorf("does not verify")
	}
	return nil
}

// paeEncode builds the DSSE Pre-Authentication Encoding:
// "DSSEv1 " LEN(type) " " type " " LEN(body) " " body, lengths in ASCII decimal,
// body the RAW payload bytes.
func paeEncode(payloadType string, body []byte) []byte {
	var b strings.Builder
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(body)))
	b.WriteByte(' ')
	out := append([]byte(b.String()), body...)
	return out
}

// verifyChain checks the leaf chains to a pinned Fulcio CA at time at — the
// Rekor-authenticated integrated time when there is one, else the leaf's own
// NotBefore (Fulcio leaves live ~10 minutes and are long expired by check
// time). Bundle-supplied intermediates augment the pinned pool.
// Returns the leaf's issuer (for the SCT check).
func verifyChain(trust *sigstore.TrustedRoot, leaf *x509.Certificate, bundleChain []*x509.Certificate, at time.Time) (*x509.Certificate, error) {
	roots, inter := trust.Pools(at)
	for _, c := range bundleChain {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})
	if err != nil {
		return nil, err
	}
	if len(chains[0]) < 2 {
		return nil, fmt.Errorf("leaf is itself a trust anchor")
	}
	return chains[0][1], nil
}

// bindDigest confirms a subject in the statement carries the sha512 of the
// installed tarball — the step that ties the attestation to THIS artifact, not
// just some artifact. integrity is the SRI "sha512-<base64>".
func bindDigest(stmt inTotoStatement, integrity string) error {
	want, err := sriSha512Hex(integrity)
	if err != nil {
		return fmt.Errorf("tarball integrity: %w", err)
	}
	for _, s := range stmt.Subject {
		if strings.EqualFold(s.Digest["sha512"], want) {
			return nil
		}
	}
	return fmt.Errorf("attestation subject digest does not match installed tarball")
}

// sriSha512Hex turns "sha512-<base64>" into the lowercase hex digest.
func sriSha512Hex(integrity string) (string, error) {
	const p = "sha512-"
	if !strings.HasPrefix(integrity, p) {
		return "", fmt.Errorf("not a sha512 SRI")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(integrity[len(p):]))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// sourceRepo digs the source repository out of the SLSA predicate. It tolerates
// SLSA v1 (buildDefinition.externalParameters.workflow.repository) and v0.2
// (invocation.configSource.uri / materials[0].uri); returns "" if none found.
func sourceRepo(stmt inTotoStatement) string {
	var pred struct {
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
				} `json:"workflow"`
			} `json:"externalParameters"`
		} `json:"buildDefinition"`
		Invocation struct {
			ConfigSource struct {
				URI string `json:"uri"`
			} `json:"configSource"`
		} `json:"invocation"`
		Materials []struct {
			URI string `json:"uri"`
		} `json:"materials"`
	}
	_ = json.Unmarshal(stmt.Predicate, &pred)
	if r := pred.BuildDefinition.ExternalParameters.Workflow.Repository; r != "" {
		return r
	}
	if r := pred.Invocation.ConfigSource.URI; r != "" {
		return r
	}
	if len(pred.Materials) > 0 {
		return pred.Materials[0].URI
	}
	return ""
}

// builderIdentity returns the CI identity that signed — the Fulcio cert's SAN
// URI (e.g. the GitHub Actions workflow ref). Empty if the cert has no URI SAN.
func builderIdentity(leaf *x509.Certificate) string {
	if len(leaf.URIs) > 0 {
		return leaf.URIs[0].String()
	}
	return ""
}
