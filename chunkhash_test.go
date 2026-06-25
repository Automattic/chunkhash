package chunkhash

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"testing"
)

// singlePass returns the reference digest produced by writing all of data to a
// fresh standard-library hasher in one shot.
func singlePass(t *testing.T, algo Algo, data []byte) string {
	t.Helper()
	var h hash.Hash
	switch algo {
	case MD5:
		h = md5.New()
	case SHA1:
		h = sha1.New()
	case SHA256:
		h = sha256.New()
	case SHA512:
		h = sha512.New()
	default:
		t.Fatalf("unknown algo %q", algo)
	}
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// makeData builds a deterministic but non-trivial byte slice of length n.
func makeData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + 7) % 251)
	}
	return b
}

// hashInChunks splits data at the given boundary offsets and feeds each chunk
// through a separate Resume round-trip, mimicking independent process runs that
// only share the serialized state.
func hashInChunks(t *testing.T, algo Algo, data []byte, bounds []int) string {
	t.Helper()

	offsets := append([]int{0}, bounds...)
	offsets = append(offsets, len(data))

	var state []byte
	for i := 0; i < len(offsets)-1; i++ {
		chunk := data[offsets[i]:offsets[i+1]]

		var (
			h   *Hasher
			err error
		)
		if state == nil {
			h, err = New(algo)
		} else {
			h, err = Resume(state) // fresh hasher, restored purely from bytes
		}
		if err != nil {
			t.Fatalf("constructing hasher: %v", err)
		}
		if _, err := h.Write(chunk); err != nil {
			t.Fatalf("writing chunk: %v", err)
		}
		if state, err = h.State(); err != nil {
			t.Fatalf("exporting state: %v", err)
		}
	}

	final, err := Resume(state)
	if err != nil {
		t.Fatalf("final resume: %v", err)
	}
	return final.SumHex()
}

func TestResumeMatchesSinglePass(t *testing.T) {
	data := makeData(4096 + 37) // not a multiple of any block size

	// Boundary sets chosen to exercise: a split inside the first block, a split
	// exactly on a 64-byte block boundary, a split on a 128-byte (sha512) block
	// boundary, and several uneven splits.
	boundarySets := [][]int{
		{1},
		{64},
		{128},
		{63, 64, 65},
		{1, 2, 3, 4096},
		{10, 200, 1000, 3000},
		{}, // single chunk, no resume — sanity check
	}

	for _, algo := range Algos() {
		want := singlePass(t, algo, data)
		for _, bounds := range boundarySets {
			got := hashInChunks(t, algo, data, bounds)
			if got != want {
				t.Errorf("%s with boundaries %v:\n got  %s\n want %s", algo, bounds, got, want)
			}
		}
	}
}

// TestManyTinyChunks stresses the buffered-tail handling by splitting every
// single byte into its own chunk, so the hasher is marshaled and restored with a
// partial block on nearly every step.
func TestManyTinyChunks(t *testing.T) {
	data := makeData(200)
	bounds := make([]int, 0, len(data)-1)
	for i := 1; i < len(data); i++ {
		bounds = append(bounds, i)
	}
	for _, algo := range Algos() {
		want := singlePass(t, algo, data)
		got := hashInChunks(t, algo, data, bounds)
		if got != want {
			t.Errorf("%s byte-by-byte: got %s want %s", algo, got, want)
		}
	}
}

// TestEmptyInput confirms an empty stream yields the well-known empty digest.
func TestEmptyInput(t *testing.T) {
	for _, algo := range Algos() {
		h, err := New(algo)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := h.SumHex(), singlePass(t, algo, nil); got != want {
			t.Errorf("%s empty: got %s want %s", algo, got, want)
		}
	}
}

// TestSumIsNonDestructive verifies that taking an interim checkpoint digest does
// not disturb the running state, so hashing can continue afterward.
func TestSumIsNonDestructive(t *testing.T) {
	data := makeData(500)
	for _, algo := range Algos() {
		h, err := New(algo)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(data[:100])
		_ = h.SumHex() // interim checkpoint; must not affect the rest
		h.Write(data[100:])
		if got, want := h.SumHex(), singlePass(t, algo, data); got != want {
			t.Errorf("%s after interim Sum: got %s want %s", algo, got, want)
		}
	}
}

func TestStateCarriesAlgo(t *testing.T) {
	h, err := New(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	h.Write([]byte("hello"))
	state, err := h.State()
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := Resume(state)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Algo() != SHA256 {
		t.Errorf("resumed algo = %s, want sha256", resumed.Algo())
	}
}

func TestUnsupportedAlgo(t *testing.T) {
	if _, err := New("crc32"); err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestResumeRejectsGarbage(t *testing.T) {
	if _, err := Resume([]byte("not json")); err == nil {
		t.Error("expected error resuming from garbage state")
	}
}

func TestImplementsIOWriter(t *testing.T) {
	// io.Copy needs a real io.Writer; confirm Hasher satisfies it by copying.
	h, _ := New(MD5)
	data := makeData(300)
	if _, err := bytes.NewReader(data).WriteTo(h); err != nil {
		t.Fatal(err)
	}
	if got, want := h.SumHex(), singlePass(t, MD5, data); got != want {
		t.Errorf("WriteTo path: got %s want %s", got, want)
	}
}
