package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// signaturesFingerprint records, for the current cacheVersion, the
// fingerprint of signatures.go.
var signaturesFingerprint = map[string]string{
	"signatures-3": "262247d68eebde7f",
}

// TestCacheVersionFollowsSignatures fails when the signatures change
// without a new cacheVersion: results cached with the old signatures
// would be reused for unchanged files, so a fixed false positive would
// still be reported and a new signature would miss files already seen.
func TestCacheVersionFollowsSignatures(t *testing.T) {
	got := fingerprint(t, "signatures.go")
	if want := signaturesFingerprint[cacheVersion]; got != want {
		t.Fatalf("signatures.go changed (fingerprint %s): give cacheVersion in cache.go a new value, "+
			"and record the fingerprint for it in signaturesFingerprint", got)
	}
}

// sniffFingerprint records, for the current uploadsCacheVersion, the
// fingerprint of sniff.go.
var sniffFingerprint = map[string]string{
	"uploads-sniff-2": "fce61120765041ba",
}

// TestUploadsCacheVersionFollowsSniff fails when the code that looks for PHP
// in media files changes without a new uploadsCacheVersion: files already
// read would keep the result of the old code.
func TestUploadsCacheVersionFollowsSniff(t *testing.T) {
	got := fingerprint(t, "sniff.go")
	if want := sniffFingerprint[uploadsCacheVersion]; got != want {
		t.Fatalf("sniff.go changed (fingerprint %s): give uploadsCacheVersion in cache.go a new value, "+
			"and record the fingerprint for it in sniffFingerprint", got)
	}
}

func fingerprint(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	return hex.EncodeToString(sum[:])[:16]
}
