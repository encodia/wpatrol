package yara

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// engineFingerprint is, for the current EngineVersion, the fingerprint of
// the code of this package.
var engineFingerprint = map[string]string{
	"1": "34908abcc9ffd677",
}

// TestEngineVersionFollowsCode fails when this package changes without a new
// EngineVersion. Results are cached with the index of the rule: with other
// code the same rule files may give other rules, and files that were clean
// would not be read again.
func TestEngineVersionFollowsCode(t *testing.T) {
	files, err := filepath.Glob("*.go") // sorted
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n")))
	}
	if got := hex.EncodeToString(h.Sum(nil))[:16]; got != engineFingerprint[EngineVersion] {
		t.Fatalf("the engine changed (fingerprint %s): give EngineVersion in rules.go a new value, "+
			"and record the fingerprint for it in engineFingerprint", got)
	}
}
