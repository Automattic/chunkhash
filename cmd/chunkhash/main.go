// Command chunkhash hashes a file one chunk at a time, with no state files on
// disk. It reads one chunk from stdin and prints two tab-separated fields:
//
//	<hex-digest>\t<state>
//
// <state> is an opaque token encoding everything needed to resume. Feed it back
// via -state on the next run to continue where you left off. After the final
// chunk the digest equals the hash of the whole concatenated file.
//
//	chunk1 -> chunkhash -algo sha256            => DIGEST1  STATE1
//	chunk2 -> chunkhash -state STATE1           => DIGEST2  STATE2
//	chunk3 -> chunkhash -state STATE2           => FINAL    STATE3   (FINAL == sha256 of whole file)
//
// -algo is required when starting fresh (no -state) and ignored on resume, since
// the algorithm travels inside the state.
package main

import (
	"chunkhash"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
)

// stateEnc keeps the state token to a single shell-friendly word: URL-safe
// alphabet, no padding, no newlines.
var stateEnc = base64.RawURLEncoding

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "chunkhash:", err)
		os.Exit(1)
	}
}

func run() error {
	algoFlag := flag.String("algo", "", "hash algorithm: md5, sha1, sha256, or sha512 (defaults to md5 when starting fresh)")
	stateFlag := flag.String("state", "", "prior state token from a previous run; resume from it instead of starting fresh")
	flag.Parse()

	h, err := openHasher(*stateFlag, chunkhash.Algo(*algoFlag))
	if err != nil {
		return err
	}

	if _, err := io.Copy(h, os.Stdin); err != nil {
		return fmt.Errorf("reading chunk: %w", err)
	}

	blob, err := h.State()
	if err != nil {
		return err
	}
	fmt.Printf("%s\t%s\n", h.SumHex(), stateEnc.EncodeToString(blob))
	return nil
}

// openHasher resumes from the -state token when given, otherwise starts a fresh
// hasher for -algo.
func openHasher(state string, algo chunkhash.Algo) (*chunkhash.Hasher, error) {
	if state != "" {
		blob, err := stateEnc.DecodeString(state)
		if err != nil {
			return nil, fmt.Errorf("decoding -state: %w", err)
		}
		return chunkhash.Resume(blob)
	}
	if algo == "" {
		algo = chunkhash.MD5
	}
	return chunkhash.New(algo)
}
