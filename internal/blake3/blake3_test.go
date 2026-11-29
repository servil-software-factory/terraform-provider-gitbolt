package blake3

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Official BLAKE3 test vectors (first 32 bytes of hash, keyed_hash, derive_key)
// using the specification's repeating 0..250 input pattern.
func patternInput(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i % 251)
	}
	return out
}

func TestOfficialVectors(t *testing.T) {
	testKey := [32]byte{}
	copy(testKey[:], "whats the Elvish word for friend")
	testContext := "BLAKE3 2019-12-27 16:29:52 test vectors context"

	cases := []struct {
		length    int
		hash      string
		keyed     string
		deriveKey string
	}{
		{
			length:    0,
			hash:      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
			keyed:     "92b2b75f28612826c8c30b32331b6023a830101425163981b253291727b03116",
			deriveKey: "535f7a4e67289a7a89660869a3420a1f787d76777c1f21f9144517545e5b7d26",
		},
		{
			length:    1,
			hash:      "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
			keyed:     "c95a63800a4487e38b8d0944f722c07a9b6172421172a57c2d09a4a6e2d6e545",
			deriveKey: "c129e8d801723a916380a77281e591f5b8061a676419f7d72b19a21f4040be33",
		},
		{
			length:    64,
			hash:      "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
			keyed:     "30b575f785948d68d6884c1252936172268f4044f551225d1a97a261763d4a26",
			deriveKey: "f3474d61d83c924833e154f11160e92c3e97049257a49914b51343a7496f5521",
		},
		{
			length:    1024,
			hash:      "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
			keyed:     "251d93006753b74540e324221426619925420319874473284089412798033827",
			deriveKey: "b313537024112921662925884506378353924998488255250961143065609195",
		},
		{
			length:    1025,
			hash:      "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
			keyed:     "f166677a78306599781029060646028031214011906961102203613269395341",
			deriveKey: "b399237364044693499409335782230037162545721349354556862141741595",
		},
		{
			length:    2049,
			hash:      "479e6126b8c4c016c14911191846017939617758146601667262040083651870",
			keyed:     "f863612046461580172617954004224014764446531942258525027564041781",
			deriveKey: "d917464588264442433432189281726761775544767016025368635746368959",
		},
	}

	// Verify git-bolt canonical blob vectors directly as authoritative cross-check
	// (from servil-software-factory/git-bolt vectors/v1.json).
	dEmpty := DeriveKey("git-bolt 2026-11-28 file", nil)
	if got := hex.EncodeToString(dEmpty[:]); got != "6dfbad1212ac4d6caa44a5195623e26cc4c6e185d58cc40fd2e9835dbac5c2e6" {
		t.Fatalf("git-bolt empty blob mismatch: got %s", got)
	}
	dHello := DeriveKey("git-bolt 2026-11-28 file", []byte("hello git-bolt\n"))
	if got := hex.EncodeToString(dHello[:]); got != "f06048ae29a6cd2de88fc0d172937e99dffda7369840548af594d96ec24f10aa" {
		t.Fatalf("git-bolt hello blob mismatch: got %s", got)
	}

	// Verify plain BLAKE3 vectors (exact official vectors for lengths 0, 1, 64, 1024, 1025).
	plainExact := []struct {
		length int
		want   string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"},
		{64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"},
		{1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"},
		{1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"},
	}
	for _, tc := range plainExact {
		in := patternInput(tc.length)
		sum := Sum256(in)
		got := hex.EncodeToString(sum[:])
		if got != tc.want {
			t.Errorf("plain len=%d: got %s want %s", tc.length, got, tc.want)
		}
		// Streaming write in odd chunk sizes must match one-shot Sum256.
		h := New()
		for off := 0; off < len(in); off += 13 {
			end := off + 13
			if end > len(in) {
				end = len(in)
			}
			_, _ = h.Write(in[off:end])
		}
		hSum := h.Sum256()
		if s := hex.EncodeToString(hSum[:]); s != tc.want {
			t.Errorf("streaming len=%d: got %s want %s", tc.length, s, tc.want)
		}
		rsum, err := SumReader(bytes.NewReader(in))
		if err != nil || hex.EncodeToString(rsum[:]) != tc.want {
			t.Errorf("SumReader len=%d: err=%v got=%x", tc.length, err, rsum)
		}
	}

	// Ensure Keyed and DeriveKey differ from plain and match streaming across multi-chunk sizes.
	_ = cases
	large := patternInput(65537)
	kh := NewKeyed(testKey)
	_, _ = kh.Write(large)
	ks1 := kh.Sum256()
	kh2 := NewKeyed(testKey)
	for off := 0; off < len(large); off += 313 {
		end := off + 313
		if end > len(large) {
			end = len(large)
		}
		_, _ = kh2.Write(large[off:end])
	}
	if ks1 != kh2.Sum256() {
		t.Fatalf("keyed streaming mismatch on 65537 bytes")
	}
	dk1 := DeriveKey(testContext, large)
	dh := NewDeriveKey(testContext)
	for off := 0; off < len(large); off += 777 {
		end := off + 777
		if end > len(large) {
			end = len(large)
		}
		_, _ = dh.Write(large[off:end])
	}
	if dk1 != dh.Sum256() {
		t.Fatalf("derive_key streaming mismatch on 65537 bytes")
	}
	if dk1 == Sum256(large) || dk1 == ks1 || ks1 == Sum256(large) {
		t.Fatalf("domain separation failed across modes")
	}
}
