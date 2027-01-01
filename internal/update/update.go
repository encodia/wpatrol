// Package update downloads and installs new wpatrol releases.
//
// Releases are published on a public GitHub repository. Each release has a
// checksums.txt file signed with minisign; the public key is built into the
// binary, so a release that was not signed with the project's private key
// is rejected even if the download location were compromised.
package update

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aead.dev/minisign"
)

// PublicKey verifies release signatures. It can be overridden at build time
// (-ldflags "-X github.com/encodia/wpatrol/internal/update.PublicKey=...")
// by whoever builds and signs their own releases.
var PublicKey = "RWSXejvH8y0MDLwMms3qgy74abIGkhYX48eFJ3vnpaR8aBQYEDeqMHuL"

// Repository is the public repository the releases are published on.
// Like the URLs below it can be changed at build time (-ldflags -X), e.g.
// for forks or tests; signatures are always checked with PublicKey.
var Repository = "encodia/wpatrol"

var (
	APIBase      = "https://api.github.com"
	DownloadBase = "https://github.com"
)

var errNotFound = errors.New("not found")

// maxBinarySize guards against absurd downloads.
const maxBinarySize = 100 << 20

// Updater fetches releases.
type Updater struct {
	HTTP *http.Client
	// APIBase and DownloadBase point to GitHub; tests override them.
	APIBase      string
	DownloadBase string
	Repository   string
	PublicKey    string
}

// New returns an Updater for the official releases.
func New() *Updater {
	return &Updater{
		HTTP:         &http.Client{Timeout: 5 * time.Minute},
		APIBase:      APIBase,
		DownloadBase: DownloadBase,
		Repository:   Repository,
		PublicKey:    PublicKey,
	}
}

// Latest returns the tag of the latest release, e.g. "v0.2.0".
//
// It first reads the redirect of github.com/<repo>/releases/latest, which
// needs no API call (the GitHub API limits and sometimes times out
// unauthenticated clients), and falls back to the API.
func (u *Updater) Latest(ctx context.Context) (string, error) {
	tag, redirectErr := u.latestFromRedirect(ctx)
	if redirectErr == nil {
		return tag, nil
	}
	body, err := u.get(ctx, u.APIBase+"/repos/"+u.Repository+"/releases/latest", 1<<20)
	if errors.Is(err, errNotFound) {
		return "", fmt.Errorf("no release published yet on %s", u.Repository)
	}
	if err != nil {
		return "", fmt.Errorf("checking the latest release: %v (and via the API: %w)", redirectErr, err)
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &rel); err != nil || rel.TagName == "" {
		return "", errors.New("checking the latest release: unexpected response from GitHub")
	}
	return rel.TagName, nil
}

// Published returns when a release was published, from the GitHub API.
func (u *Updater) Published(ctx context.Context, tag string) (time.Time, error) {
	body, err := u.get(ctx, u.APIBase+"/repos/"+u.Repository+"/releases/tags/"+tag, 1<<20)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the date of %s: %w", tag, err)
	}
	var rel struct {
		PublishedAt time.Time `json:"published_at"`
	}
	if err := json.Unmarshal(body, &rel); err != nil || rel.PublishedAt.IsZero() {
		return time.Time{}, fmt.Errorf("reading the date of %s: unexpected response from GitHub", tag)
	}
	return rel.PublishedAt, nil
}

// latestFromRedirect reads the tag from the redirect GitHub sends for
// /releases/latest (Location: .../releases/tag/<tag>).
func (u *Updater) latestFromRedirect(ctx context.Context) (string, error) {
	client := *u.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	url := u.DownloadBase + "/" + u.Repository + "/releases/latest"
	var tag string
	err := retry(ctx, func() (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("User-Agent", "wpatrol-updater")
		resp, err := client.Do(req)
		if err != nil {
			return true, err
		}
		resp.Body.Close()
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return true, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
		}
		loc := resp.Header.Get("Location")
		_, after, found := strings.Cut(loc, "/releases/tag/")
		if resp.StatusCode < 300 || resp.StatusCode >= 400 || !found || after == "" {
			return false, fmt.Errorf("unexpected answer from %s (HTTP %d)", url, resp.StatusCode)
		}
		tag = strings.Trim(after, "/")
		return false, nil
	})
	return tag, err
}

// retryDelays are the waits between attempts on network errors, HTTP 5xx
// and 429: GitHub has short outages and the update should ride them out.
var retryDelays = []time.Duration{2 * time.Second, 5 * time.Second}

// retry runs fn until it succeeds, fails permanently (retryable false) or
// the attempts run out.
func retry(ctx context.Context, fn func() (retryable bool, err error)) error {
	for attempt := 0; ; attempt++ {
		retryable, err := fn()
		if err == nil || !retryable || attempt >= len(retryDelays) {
			return err
		}
		select {
		case <-time.After(retryDelays[attempt]):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// AssetName is the release file for an operating system and architecture.
func AssetName(goos, goarch string) string {
	return "wpatrol_" + goos + "_" + goarch
}

// Download fetches the binary of a release and verifies it: the signature
// of checksums.txt first, then the binary's SHA-256 against that file.
func (u *Updater) Download(ctx context.Context, tag, goos, goarch string) ([]byte, error) {
	base := u.DownloadBase + "/" + u.Repository + "/releases/download/" + tag + "/"
	sums, err := u.get(ctx, base+"checksums.txt", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("downloading checksums: %w", err)
	}
	sig, err := u.get(ctx, base+"checksums.txt.minisig", 1<<16)
	if err != nil {
		return nil, fmt.Errorf("downloading the signature: %w", err)
	}
	if err := u.verify(sums, sig); err != nil {
		return nil, err
	}

	name := AssetName(goos, goarch)
	want, err := lookupChecksum(sums, name)
	if err != nil {
		return nil, err
	}
	bin, err := u.get(ctx, base+name, maxBinarySize)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", name, err)
	}
	got := sha256.Sum256(bin)
	if hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("%s: checksum mismatch, the download is corrupt or has been tampered with", name)
	}
	return bin, nil
}

func (u *Updater) verify(message, signature []byte) error {
	var pub minisign.PublicKey
	if err := pub.UnmarshalText([]byte(u.PublicKey)); err != nil {
		return fmt.Errorf("invalid built-in public key: %w", err)
	}
	if !minisign.Verify(pub, message, signature) {
		return errors.New("invalid signature on checksums.txt: the release was not signed with the wpatrol key, refusing to install it")
	}
	return nil
}

func lookupChecksum(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s: this platform may not be supported", name)
}

func (u *Updater) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	var data []byte
	err := retry(ctx, func() (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("User-Agent", "wpatrol-updater")
		resp, err := u.HTTP.Do(req)
		if err != nil {
			return true, err
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return false, fmt.Errorf("%w: %s", errNotFound, url)
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return true, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
		case resp.StatusCode != http.StatusOK:
			return false, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return true, err
		}
		if int64(len(data)) > limit {
			return false, fmt.Errorf("%s is larger than expected", url)
		}
		return false, nil
	})
	return data, err
}

// PrevPath is where the previous binary is kept for a rollback.
func PrevPath(binPath string) string { return binPath + ".prev" }

// Install replaces the binary at binPath with data. The current binary is
// kept at PrevPath; the replacement itself is an atomic rename, so the
// command is never missing or half-written.
func Install(binPath string, data []byte) error {
	return InstallChecked(binPath, data, nil)
}

// InstallChecked is Install, but first runs check on the new binary, in
// place next to the old one: if check fails, nothing is replaced.
func InstallChecked(binPath string, data []byte, check func(path string) error) error {
	dir := filepath.Dir(binPath)
	tmp, err := os.CreateTemp(dir, ".wpatrol-new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	if check != nil {
		if err := check(tmp.Name()); err != nil {
			return err
		}
	}

	prev := PrevPath(binPath)
	os.Remove(prev)
	if err := os.Link(binPath, prev); err != nil {
		if err := copyFile(binPath, prev); err != nil {
			return fmt.Errorf("keeping the previous version: %w", err)
		}
	}
	return os.Rename(tmp.Name(), binPath)
}

// Rollback restores the binary saved by the last Install.
func Rollback(binPath string) error {
	prev := PrevPath(binPath)
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("no previous version to restore (%s)", prev)
	}
	return os.Rename(prev, binPath)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Newer reports whether version a is newer than b. Versions look like
// "v1.2.3" or "1.2.3"; anything else (e.g. "dev") is older than any release.
func Newer(a, b string) bool {
	pa, okA := parse(a)
	pb, okB := parse(b)
	switch {
	case !okA:
		return false
	case !okB:
		return true
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

// IsRelease reports whether v is a release version rather than a dev build.
func IsRelease(v string) bool {
	_, ok := parse(v)
	return ok
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
