// Package gitbolt implements the normative git-bolt-blake3-v1 canonicalization,
// chain verification, and digest-bound identifier (<ref>+blake3-<64-hex>)
// specification from servil-software-factory/git-bolt (SPEC.md).
package gitbolt

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// CanonicalProfileID uniquely names the canonicalization profile implemented here.
	CanonicalProfileID = "git-bolt-blake3-v1"
	// HeaderAlgoToken permanently maps to CanonicalProfileID in commit headers.
	HeaderAlgoToken = "blake3"

	CtxFile   = "git-bolt 2026-11-28 file"
	CtxDir    = "git-bolt 2026-11-28 directory"
	CtxCommit = "git-bolt 2026-11-28 commit"
)

// OID is a 20-byte Git SHA-1 object ID.
type OID [20]byte

// Digest is a 32-byte BLAKE3 digest.
type Digest [32]byte

var ZeroOID OID

// EncodeHex encodes b as lowercase ASCII hex.
func EncodeHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}

func (o OID) Hex() string    { return EncodeHex(o[:]) }
func (d Digest) Hex() string { return EncodeHex(d[:]) }

// DecodeLowerHex decodes an exact-length lowercase ASCII hex string.
// Uppercase hex characters are strictly rejected (SPEC.md §0).
func DecodeLowerHex(s string, wantBytes int) ([]byte, error) {
	if len(s) != wantBytes*2 {
		return nil, fmt.Errorf("expected %d lowercase hex characters, got %d", wantBytes*2, len(s))
	}
	out := make([]byte, wantBytes)
	for i := 0; i < wantBytes; i++ {
		hi, ok := fromLowerHexDigit(s[i*2])
		if !ok {
			return nil, fmt.Errorf("invalid lowercase hex character %q at index %d", s[i*2], i*2)
		}
		lo, ok := fromLowerHexDigit(s[i*2+1])
		if !ok {
			return nil, fmt.Errorf("invalid lowercase hex character %q at index %d", s[i*2+1], i*2+1)
		}
		out[i] = (hi << 4) | lo
	}
	return out, nil
}

func fromLowerHexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

func isASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// ParseOID parses a 40-character lowercase hex SHA-1 OID.
func ParseOID(s string) (OID, error) {
	raw, err := DecodeLowerHex(s, 20)
	if err != nil {
		return OID{}, err
	}
	var out OID
	copy(out[:], raw)
	return out, nil
}

// ParseDigest parses a 64-character lowercase hex BLAKE3 digest.
func ParseDigest(s string) (Digest, error) {
	raw, err := DecodeLowerHex(s, 32)
	if err != nil {
		return Digest{}, err
	}
	var out Digest
	copy(out[:], raw)
	return out, nil
}

// ParsedDigestBoundRef holds the parsed result of a ref or tag string.
type ParsedDigestBoundRef struct {
	BaseRef string
	Digest  *Digest
	IsBound bool
}

// ExtractBlake3PinFromRefname implements SPEC.md §4 strictly:
// splits on '/', splits each segment on '.' or '+', validates blake3-<64-hex>
// lowercase pins, rejects uppercase, rejects conflicting pins, rejects malformed
// >=40-char or revision-operator payloads, and rejects '^', '~', or '..' walks
// when a valid pin is present.
func ExtractBlake3PinFromRefname(ref string) (*Digest, error) {
	var found *Digest
	for _, seg := range strings.Split(ref, "/") {
		for _, tok := range strings.FieldsFunc(seg, func(r rune) bool { return r == '.' || r == '+' }) {
			if !strings.HasPrefix(tok, "blake3-") {
				continue
			}
			payload := tok[len("blake3-"):]
			allHex := len(payload) == 64
			if allHex {
				for i := 0; i < len(payload); i++ {
					if !isASCIIHex(payload[i]) {
						allHex = false
						break
					}
				}
			}
			if allHex {
				d, err := ParseDigest(payload)
				if err != nil {
					return nil, fmt.Errorf("malformed BLAKE3 pin in ref %q: %w", ref, err)
				}
				if found != nil && *found != d {
					return nil, fmt.Errorf("conflicting BLAKE3 pins in ref %q: %s vs %s", ref, found.Hex(), d.Hex())
				}
				copyD := d
				found = &copyD
			} else if len(payload) >= 40 || strings.ContainsAny(payload, "~^@:") {
				return nil, fmt.Errorf("malformed BLAKE3 pin token %q in ref %q (expected 64 lowercase hex characters)", tok, ref)
			}
		}
	}
	if found != nil && (strings.ContainsAny(ref, "^~") || strings.Contains(ref, "..")) {
		return nil, fmt.Errorf("ambiguous revision walk combined with BLAKE3 pin in ref %q", ref)
	}
	return found, nil
}

// ParseDigestBoundRef parses a ref or tag string into its base name and optional
// BLAKE3 pin. If the ref ends with "+blake3-<64-hex>", BaseRef strips that suffix.
func ParseDigestBoundRef(ref string) (ParsedDigestBoundRef, error) {
	if strings.TrimSpace(ref) == "" {
		return ParsedDigestBoundRef{}, errors.New("ref must not be empty")
	}
	pin, err := ExtractBlake3PinFromRefname(ref)
	if err != nil {
		return ParsedDigestBoundRef{}, err
	}
	if pin == nil {
		return ParsedDigestBoundRef{BaseRef: ref, Digest: nil, IsBound: false}, nil
	}
	suffix := "+blake3-" + pin.Hex()
	base := ref
	if strings.HasSuffix(ref, suffix) {
		base = strings.TrimSuffix(ref, suffix)
	}
	return ParsedDigestBoundRef{BaseRef: base, Digest: pin, IsBound: true}, nil
}

// BindDigestRef constructs a canonical digest-bound identifier `<base>+blake3-<64-hex>`.
// If base already carries a matching `+blake3-<64-hex>` pin, it returns base idempotently;
// if base carries a different pin or invalid characters, it fails closed.
func BindDigestRef(baseRef string, digestHex string) (string, error) {
	if baseRef == "" {
		return "", errors.New("base ref must not be empty")
	}
	if strings.ContainsAny(baseRef, " \t\r\n^~:") || strings.Contains(baseRef, "..") {
		return "", fmt.Errorf("invalid characters in base ref %q", baseRef)
	}
	d, err := ParseDigest(digestHex)
	if err != nil {
		return "", fmt.Errorf("invalid BLAKE3 digest %q: %w", digestHex, err)
	}
	existing, err := ExtractBlake3PinFromRefname(baseRef)
	if err != nil {
		return "", err
	}
	if existing != nil {
		if *existing != d {
			return "", fmt.Errorf("ref %q already carries a different BLAKE3 pin (%s != %s)", baseRef, existing.Hex(), d.Hex())
		}
		return baseRef, nil
	}
	return baseRef + "+blake3-" + d.Hex(), nil
}

// VerifyDigestBoundRef asserts that ref carries a valid BLAKE3 pin matching expectedHex.
func VerifyDigestBoundRef(ref string, expectedHex string) (Digest, error) {
	want, err := ParseDigest(expectedHex)
	if err != nil {
		return Digest{}, fmt.Errorf("invalid expected BLAKE3 digest %q: %w", expectedHex, err)
	}
	pin, err := ExtractBlake3PinFromRefname(ref)
	if err != nil {
		return Digest{}, err
	}
	if pin == nil {
		return Digest{}, fmt.Errorf("ref %q does not carry a +blake3-<64-hex> digest pin", ref)
	}
	if *pin != want {
		return Digest{}, fmt.Errorf("ref %q pins %s, expected %s", ref, pin.Hex(), want.Hex())
	}
	return *pin, nil
}

// AgreeDigest reconciles two optional expected digests (e.g. ref pin vs expect_blake3).
func AgreeDigest(a, b *Digest) (*Digest, error) {
	if a != nil && b != nil {
		if *a != *b {
			return nil, fmt.Errorf("conflicting BLAKE3 expectations: ref pins %s, expect_blake3 requests %s", a.Hex(), b.Hex())
		}
		c := *a
		return &c, nil
	}
	if a != nil {
		c := *a
		return &c, nil
	}
	if b != nil {
		c := *b
		return &c, nil
	}
	return nil, nil
}
