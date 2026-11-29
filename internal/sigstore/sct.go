package sigstore

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"time"
)

// oidSCTList is the embedded SCT list extension (RFC 6962 §3.3).
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// VerifySCT checks the leaf's embedded Signed Certificate Timestamps: at least
// one must be a pinned CT log's signature over the precertificate (the leaf's
// TBS minus the SCT extension, plus the issuer key hash) — proof Fulcio logged
// the cert publicly before using it. err (wrapping ErrMismatch) = an SCT from a
// pinned log that does not verify. ok=false, err=nil = nothing checkable (no
// SCT, or only logs we don't pin) — the caller notes it, never accuses.
func (tr *TrustedRoot) VerifySCT(leaf, issuer *x509.Certificate) (ok bool, note string, err error) {
	var ext []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidSCTList) {
			ext = e.Value
		}
	}
	if ext == nil {
		return false, "no embedded SCT", nil
	}
	var list []byte
	if _, err := asn1.Unmarshal(ext, &list); err != nil {
		return false, "", mismatch("SCT list not an OCTET STRING")
	}
	scts, err := splitSCTs(list)
	if err != nil {
		return false, "", mismatch("SCT list: %v", err)
	}
	tbs, err := precertTBS(leaf.RawTBSCertificate)
	if err != nil {
		return false, "", mismatch("precertificate: %v", err)
	}
	ikh := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	for _, s := range scts {
		log := tr.ctlog(s.logID)
		if log == nil {
			continue
		}
		if !VerifySig(log.Key, s.signedData(ikh[:], tbs), s.sig) {
			return false, "", mismatch("SCT from a pinned CT log does not verify")
		}
		if !log.ValidFor.covers(s.at) {
			return false, "", mismatch("SCT time outside the CT log key's validity")
		}
		return true, "SCT verified", nil
	}
	return false, "SCT from a CT log not in the embedded trust root", nil
}

func (tr *TrustedRoot) ctlog(id []byte) *Log {
	for i := range tr.CTLogs {
		if string(tr.CTLogs[i].ID[:]) == string(id) {
			return &tr.CTLogs[i]
		}
	}
	return nil
}

type sct struct {
	logID      []byte
	ts         uint64
	at         time.Time
	extensions []byte
	sig        []byte
}

// signedData is the RFC 6962 §3.2 digitally-signed struct for a precert entry.
func (s sct) signedData(issuerKeyHash, tbs []byte) []byte {
	b := []byte{0, 0} // v1, certificate_timestamp
	b = binary.BigEndian.AppendUint64(b, s.ts)
	b = append(b, 0, 1) // precert_entry
	b = append(b, issuerKeyHash...)
	b = append(b, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs)))
	b = append(b, tbs...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.extensions)))
	return append(b, s.extensions...)
}

// splitSCTs parses a TLS SignedCertificateTimestampList.
func splitSCTs(b []byte) ([]sct, error) {
	take := func(n int) ([]byte, error) {
		if len(b) < n {
			return nil, fmt.Errorf("truncated")
		}
		out := b[:n]
		b = b[n:]
		return out, nil
	}
	u16 := func() (int, error) {
		v, err := take(2)
		if err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(v)), nil
	}
	total, err := u16()
	if err != nil || total != len(b) {
		return nil, fmt.Errorf("bad list length")
	}
	var out []sct
	for len(b) > 0 {
		n, err := u16()
		if err != nil {
			return nil, err
		}
		one, err := take(n)
		if err != nil {
			return nil, err
		}
		s, err := parseSCT(one)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// parseSCT: version(1) logID(32) timestamp(8) ext(2+n) hash(1) sigalg(1) sig(2+n).
func parseSCT(b []byte) (sct, error) {
	if len(b) < 1+32+8+2 || b[0] != 0 {
		return sct{}, fmt.Errorf("not a v1 SCT")
	}
	s := sct{logID: b[1:33], ts: binary.BigEndian.Uint64(b[33:41])}
	s.at = time.UnixMilli(int64(s.ts))
	rest := b[41:]
	n := int(binary.BigEndian.Uint16(rest))
	if len(rest) < 2+n+4 {
		return sct{}, fmt.Errorf("SCT truncated")
	}
	s.extensions, rest = rest[2:2+n], rest[2+n:]
	n = int(binary.BigEndian.Uint16(rest[2:4]))
	if len(rest) != 4+n {
		return sct{}, fmt.Errorf("SCT signature length mismatch")
	}
	s.sig = rest[4:]
	return s, nil
}

// precertTBS re-encodes a TBSCertificate with the SCT list extension removed —
// the bytes the CT log actually signed.
func precertTBS(raw []byte) ([]byte, error) {
	var tbs asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &tbs); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("TBS not one SEQUENCE")
	}
	var fields []byte
	for in := tbs.Bytes; len(in) > 0; {
		var f asn1.RawValue
		var err error
		if in, err = asn1.Unmarshal(in, &f); err != nil {
			return nil, err
		}
		if f.Class == asn1.ClassContextSpecific && f.Tag == 3 { // [3] extensions
			var exts []asn1.RawValue
			if _, err := asn1.Unmarshal(f.Bytes, &exts); err != nil {
				return nil, err
			}
			var kept []byte
			for _, e := range exts {
				var id asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(e.Bytes, &id); err == nil && id.Equal(oidSCTList) {
					continue
				}
				kept = append(kept, e.FullBytes...)
			}
			seq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: kept})
			wrapped, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: seq})
			fields = append(fields, wrapped...)
			continue
		}
		fields = append(fields, f.FullBytes...)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: fields})
}
