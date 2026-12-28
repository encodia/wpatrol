package checks

// The code that decides whether the head of a non-PHP file in uploads hides
// PHP code. Results are cached per file (see uploadsCacheVersion): a test
// fails when this file changes without a new uploadsCacheVersion.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
)

// sniffBytes is how much of each non-PHP file is inspected for PHP code.
// Payloads disguised as images (the classic fake .ico) start with PHP code,
// and reading only the head keeps large media libraries cheap to scan.
const sniffBytes = 1024

var (
	// phpAtStart matches a file that is PHP from its first byte (the classic
	// fake .ico). The short "<?=" tag only counts there.
	phpAtStart = regexp.MustCompile(`(?i)^(\xef\xbb\xbf)?\s*<\?(php\s|=)`)
	// phpAnywhere matches a full opening tag followed by whitespace anywhere
	// in the head, e.g. after a GIF header in a polyglot file. Shorter
	// patterns such as "<?=" appear by chance in compressed image data: on
	// 300,000 random images they produced a dozen false positives.
	phpAnywhere = regexp.MustCompile(`(?i)<\?php\s`)
)

// startsWithPHP reports whether the first sniffBytes of a file contain PHP
// code: a file starting with an opening tag, or a full "<?php" tag anywhere.
func startsWithPHP(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, sniffBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false, err
	}
	head := buf[:n]
	if isArchive(head) {
		return false, nil
	}
	if guardHeader.Match(head) {
		// Some plugins start their log files with "<?php exit; ?>" so that the
		// file cannot be read through the web: protective, not malicious.
		return false, nil
	}
	return phpAtStart.Match(head) || phpAnywhere.Match(head), nil
}

var guardHeader = regexp.MustCompile(`(?i)^\s*<\?php\s+(exit|die)\b[^?]*\?>`)

// archiveMagic identifies compressed or archive formats. Their content can
// legitimately include PHP source (a plugin's .zip), and the web server never
// executes them, so only a PHP tag at the very start would be suspicious.
var archiveMagic = [][]byte{
	[]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("PK\x07\x08"), // zip
	{0x1f, 0x8b},                       // gzip
	[]byte("BZh"),                      // bzip2
	{0xfd, '7', 'z', 'X', 'Z', 0x00},   // xz
	{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, // 7z
	[]byte("Rar!\x1a\x07"),             // rar
	{0x28, 0xb5, 0x2f, 0xfd},           // zstd
	[]byte("%PDF-"),                    // pdf
}

func isArchive(head []byte) bool {
	for _, m := range archiveMagic {
		if bytes.HasPrefix(head, m) {
			return true
		}
	}
	// tar: "ustar" at offset 257.
	return len(head) >= 262 && string(head[257:262]) == "ustar"
}
