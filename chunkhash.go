// Package chunkhash computes a cryptographic checksum over data that arrives in
// multiple parts (for example a chunked upload), without needing the whole input
// in memory or on disk at once.
//
// It works by exploiting a guarantee of Go's standard-library hashers: the
// hash.Hash values returned by md5.New, sha1.New, sha256.New and sha512.New all
// implement encoding.BinaryMarshaler and encoding.BinaryUnmarshaler. The
// marshaled blob captures the *entire* intermediate state of the hasher — the
// running registers, the total number of bytes seen so far, and any buffered
// tail bytes that do not yet fill a complete block. Feeding that state back into
// a fresh hasher lets you resume exactly where you left off, even when a chunk
// boundary falls in the middle of a block.
//
// As a result, hashing chunk1 then resuming and hashing chunk2 produces a digest
// that is byte-for-byte identical to hashing the single concatenation
// chunk1||chunk2. Chunks must be supplied in order; the hash functions are not
// commutative.
package chunkhash

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
)

// Algo identifies a supported hash algorithm.
type Algo string

const (
	MD5    Algo = "md5"
	SHA1   Algo = "sha1"
	SHA256 Algo = "sha256"
	SHA512 Algo = "sha512"
)

// factories maps each supported algorithm to its standard-library constructor.
// Every hasher these return is known to implement the binary marshaler
// interfaces, which the rest of this package relies on.
var factories = map[Algo]func() hash.Hash{
	MD5:    md5.New,
	SHA1:   sha1.New,
	SHA256: sha256.New,
	SHA512: sha512.New,
}

// Algos returns the supported algorithms in a stable order. Useful for help text
// and validation.
func Algos() []Algo {
	return []Algo{MD5, SHA1, SHA256, SHA512}
}

// stateEnvelope is the serialized form of a Hasher. It pairs the algorithm name
// with the opaque blob produced by the underlying hasher's MarshalBinary so that
// Resume can pick the right constructor and restore the state.
type stateEnvelope struct {
	Algo  Algo   `json:"algo"`
	State []byte `json:"state"` // opaque output of hash.Hash.MarshalBinary
}

// Hasher is a resumable wrapper around a standard-library hash.Hash.
//
// A Hasher is not safe for concurrent use.
type Hasher struct {
	algo Algo
	h    hash.Hash
}

// New creates a fresh Hasher for the given algorithm. It returns an error if the
// algorithm is not one of the supported constants.
func New(algo Algo) (*Hasher, error) {
	factory, ok := factories[algo]
	if !ok {
		return nil, fmt.Errorf("chunkhash: unsupported algorithm %q", algo)
	}
	return &Hasher{algo: algo, h: factory()}, nil
}

// Resume reconstructs a Hasher from state previously produced by (*Hasher).State.
// The returned Hasher continues exactly where the earlier one left off: writing
// the next chunk and then calling Sum yields the same digest as if all chunks had
// been written to a single hasher in order.
func Resume(state []byte) (*Hasher, error) {
	var env stateEnvelope
	if err := json.Unmarshal(state, &env); err != nil {
		return nil, fmt.Errorf("chunkhash: decoding state: %w", err)
	}
	h, err := New(env.Algo)
	if err != nil {
		return nil, err
	}
	// Every factory hasher implements BinaryUnmarshaler; assert and restore.
	u, ok := h.h.(encoding.BinaryUnmarshaler)
	if !ok {
		return nil, fmt.Errorf("chunkhash: %s hasher does not support state restore", env.Algo)
	}
	if err := u.UnmarshalBinary(env.State); err != nil {
		return nil, fmt.Errorf("chunkhash: restoring %s state: %w", env.Algo, err)
	}
	return h, nil
}

// Write feeds the next bytes of the current chunk into the hasher. It never
// returns an error (matching the contract of hash.Hash), but the signature
// implements io.Writer so a Hasher can be used directly with io.Copy.
func (h *Hasher) Write(p []byte) (int, error) {
	return h.h.Write(p)
}

// Algo reports which algorithm this Hasher computes.
func (h *Hasher) Algo() Algo {
	return h.algo
}

// Sum returns the digest of everything written so far. Like the standard library,
// it does not change the hasher's state, so you may call it to record an interim
// checkpoint digest and still keep writing.
func (h *Hasher) Sum() []byte {
	return h.h.Sum(nil)
}

// SumHex returns Sum encoded as a lowercase hex string.
func (h *Hasher) SumHex() string {
	return hex.EncodeToString(h.Sum())
}

// State serializes the full resumable state of the hasher (algorithm plus the
// underlying hasher's marshaled bytes). Pass the result to Resume to continue
// with the next chunk, possibly in a different process or on a different machine.
func (h *Hasher) State() ([]byte, error) {
	m, ok := h.h.(encoding.BinaryMarshaler)
	if !ok {
		return nil, fmt.Errorf("chunkhash: %s hasher does not support state export", h.algo)
	}
	blob, err := m.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("chunkhash: exporting %s state: %w", h.algo, err)
	}
	return json.Marshal(stateEnvelope{Algo: h.algo, State: blob})
}
