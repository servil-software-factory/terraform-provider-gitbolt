// Package blake3 implements the BLAKE3 cryptographic hash function
// (plain hash, keyed hash, and derive_key modes, 32-byte output) from the
// BLAKE3 specification with zero external dependencies.
package blake3

import (
	"encoding/binary"
	"io"
	"math/bits"
)

const (
	OutLen   = 32
	KeyLen   = 32
	BlockLen = 64
	ChunkLen = 1024

	flagChunkStart        = 1 << 0
	flagChunkEnd          = 1 << 1
	flagParent            = 1 << 2
	flagRoot              = 1 << 3
	flagKeyedHash         = 1 << 4
	flagDeriveKeyContext  = 1 << 5
	flagDeriveKeyMaterial = 1 << 6
)

var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var msgPerm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func g(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func round(s *[16]uint32, m *[16]uint32) {
	g(s, 0, 4, 8, 12, m[0], m[1])
	g(s, 1, 5, 9, 13, m[2], m[3])
	g(s, 2, 6, 10, 14, m[4], m[5])
	g(s, 3, 7, 11, 15, m[6], m[7])
	g(s, 0, 5, 10, 15, m[8], m[9])
	g(s, 1, 6, 11, 12, m[10], m[11])
	g(s, 2, 7, 8, 13, m[12], m[13])
	g(s, 3, 4, 9, 14, m[14], m[15])
}

func compress(cv [8]uint32, block [16]uint32, counter uint64, blockLen, flags uint32) [16]uint32 {
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
		iv[0], iv[1], iv[2], iv[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	m := block
	for r := 0; r < 7; r++ {
		round(&s, &m)
		if r < 6 {
			var next [16]uint32
			for i := 0; i < 16; i++ {
				next[i] = m[msgPerm[i]]
			}
			m = next
		}
	}
	for i := 0; i < 8; i++ {
		s[i] ^= s[i+8]
		s[i+8] ^= cv[i]
	}
	return s
}

func wordsFromLEBytes(b []byte) [16]uint32 {
	var buf [BlockLen]byte
	copy(buf[:], b)
	var out [16]uint32
	for i := 0; i < 16; i++ {
		out[i] = binary.LittleEndian.Uint32(buf[i*4 : i*4+4])
	}
	return out
}

func first8Words(s [16]uint32) [8]uint32 {
	return [8]uint32{s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]}
}

func wordsToBytes32(w [8]uint32) [OutLen]byte {
	var out [OutLen]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], w[i])
	}
	return out
}

func bytesToWords8(b [KeyLen]byte) [8]uint32 {
	var out [8]uint32
	for i := 0; i < 8; i++ {
		out[i] = binary.LittleEndian.Uint32(b[i*4 : i*4+4])
	}
	return out
}

type output struct {
	inputCV  [8]uint32
	block    [16]uint32
	counter  uint64
	blockLen uint32
	flags    uint32
}

func (o output) chainingValue() [8]uint32 {
	return first8Words(compress(o.inputCV, o.block, o.counter, o.blockLen, o.flags))
}

func (o output) rootBytes() [OutLen]byte {
	return wordsToBytes32(first8Words(compress(o.inputCV, o.block, 0, o.blockLen, o.flags|flagRoot)))
}

type chunkState struct {
	cv           [8]uint32
	chunkCounter uint64
	buf          [BlockLen]byte
	bufLen       uint8
	blocksComp   uint8
	flags        uint32
}

func newChunkState(key [8]uint32, chunkCounter uint64, flags uint32) chunkState {
	return chunkState{cv: key, chunkCounter: chunkCounter, flags: flags}
}

func (cs *chunkState) len() int {
	return int(cs.blocksComp)*BlockLen + int(cs.bufLen)
}

func (cs *chunkState) startFlag() uint32 {
	if cs.blocksComp == 0 {
		return flagChunkStart
	}
	return 0
}

func (cs *chunkState) update(input []byte) {
	for len(input) > 0 {
		if int(cs.bufLen) == BlockLen {
			words := wordsFromLEBytes(cs.buf[:])
			cs.cv = first8Words(compress(cs.cv, words, cs.chunkCounter, BlockLen, cs.flags|cs.startFlag()))
			cs.blocksComp++
			cs.buf = [BlockLen]byte{}
			cs.bufLen = 0
		}
		take := BlockLen - int(cs.bufLen)
		if take > len(input) {
			take = len(input)
		}
		copy(cs.buf[cs.bufLen:int(cs.bufLen)+take], input[:take])
		cs.bufLen += uint8(take)
		input = input[take:]
	}
}

func (cs *chunkState) output() output {
	return output{
		inputCV:  cs.cv,
		block:    wordsFromLEBytes(cs.buf[:cs.bufLen]),
		counter:  cs.chunkCounter,
		blockLen: uint32(cs.bufLen),
		flags:    cs.flags | cs.startFlag() | flagChunkEnd,
	}
}

func parentOutput(left, right [8]uint32, key [8]uint32, flags uint32) output {
	var block [16]uint32
	copy(block[:8], left[:])
	copy(block[8:], right[:])
	return output{
		inputCV:  key,
		block:    block,
		counter:  0,
		blockLen: BlockLen,
		flags:    flags | flagParent,
	}
}

func parentCV(left, right [8]uint32, key [8]uint32, flags uint32) [8]uint32 {
	return parentOutput(left, right, key, flags).chainingValue()
}

// Hasher computes a 32-byte BLAKE3 digest incrementally.
type Hasher struct {
	chunk      chunkState
	key        [8]uint32
	cvStack    [54][8]uint32
	cvStackLen uint8
	flags      uint32
}

// New returns a plain BLAKE3 Hasher.
func New() *Hasher {
	return newInternal(iv, 0)
}

// NewKeyed returns a keyed-mode BLAKE3 Hasher.
func NewKeyed(key [KeyLen]byte) *Hasher {
	return newInternal(bytesToWords8(key), flagKeyedHash)
}

// DeriveContextKey derives the 8-word context key for derive_key mode.
func DeriveContextKey(context string) [8]uint32 {
	ctxHasher := newInternal(iv, flagDeriveKeyContext)
	ctxHasher.Write([]byte(context))
	return bytesToWords8(ctxHasher.Sum256())
}

// NewDeriveKey returns a derive_key-mode BLAKE3 Hasher for context.
func NewDeriveKey(context string) *Hasher {
	return newInternal(DeriveContextKey(context), flagDeriveKeyMaterial)
}

// NewDeriveKeyWithContextKey returns a derive_key-mode BLAKE3 Hasher reusing a
// pre-derived context key.
func NewDeriveKeyWithContextKey(ctxKey [8]uint32) *Hasher {
	return newInternal(ctxKey, flagDeriveKeyMaterial)
}

func newInternal(key [8]uint32, flags uint32) *Hasher {
	return &Hasher{
		chunk: newChunkState(key, 0, flags),
		key:   key,
		flags: flags,
	}
}

func (h *Hasher) pushStack(cv [8]uint32) {
	h.cvStack[h.cvStackLen] = cv
	h.cvStackLen++
}

func (h *Hasher) popStack() [8]uint32 {
	h.cvStackLen--
	return h.cvStack[h.cvStackLen]
}

func (h *Hasher) addChunkCV(newCV [8]uint32, totalChunks uint64) {
	for totalChunks&1 == 0 {
		newCV = parentCV(h.popStack(), newCV, h.key, h.flags)
		totalChunks >>= 1
	}
	h.pushStack(newCV)
}

// Write incorporates p into the hash state (implements io.Writer).
func (h *Hasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.chunk.len() == ChunkLen {
			cv := h.chunk.output().chainingValue()
			totalChunks := h.chunk.chunkCounter + 1
			h.addChunkCV(cv, totalChunks)
			h.chunk = newChunkState(h.key, totalChunks, h.flags)
		}
		take := ChunkLen - h.chunk.len()
		if take > len(p) {
			take = len(p)
		}
		h.chunk.update(p[:take])
		p = p[take:]
	}
	return n, nil
}

// Sum256 returns the 32-byte BLAKE3 digest without mutating h.
func (h *Hasher) Sum256() [OutLen]byte {
	out := h.chunk.output()
	remaining := int(h.cvStackLen)
	for remaining > 0 {
		remaining--
		out = parentOutput(h.cvStack[remaining], out.chainingValue(), h.key, h.flags)
	}
	return out.rootBytes()
}

// Sum256 computes the plain 32-byte BLAKE3 digest of input.
func Sum256(input []byte) [OutLen]byte {
	h := New()
	_, _ = h.Write(input)
	return h.Sum256()
}

// DeriveKey computes the 32-byte BLAKE3 derive_key digest for (context, input).
func DeriveKey(context string, input []byte) [OutLen]byte {
	h := NewDeriveKey(context)
	_, _ = h.Write(input)
	return h.Sum256()
}

// DeriveKeyWithContextKey computes a derive_key digest using a pre-derived context key.
func DeriveKeyWithContextKey(ctxKey [8]uint32, input []byte) [OutLen]byte {
	h := NewDeriveKeyWithContextKey(ctxKey)
	_, _ = h.Write(input)
	return h.Sum256()
}

// SumReader computes the plain 32-byte BLAKE3 digest of r.
func SumReader(r io.Reader) ([OutLen]byte, error) {
	h := New()
	if _, err := io.Copy(h, r); err != nil {
		return [OutLen]byte{}, err
	}
	return h.Sum256(), nil
}
