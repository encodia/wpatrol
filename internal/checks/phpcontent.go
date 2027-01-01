package checks

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Heuristics that tell legitimate PHP files found in uploads (written there
// by plugins) from planted code. A file that also contains anything from
// dangerousPHP is never considered legitimate.

// maxClassifySize bounds how much of a PHP file is read to classify it.
const maxClassifySize = 1 << 20

var dangerousPHP = regexp.MustCompile(`(?i)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|move_uploaded_file|file_put_contents|fsockopen|curl_exec|preg_replace_callback)\s*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"]HTTP_|` + "`")

// webInputOrObfuscation is the part of dangerousPHP that never belongs in a
// legitimate deployment recipe, which may run shell commands on purpose:
// code evaluation, obfuscation and request input.
var webInputOrObfuscation = regexp.MustCompile(`(?i)\b(eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|create_function)\s*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"]HTTP_`)

// exitFirst matches a file whose first statement is an unconditional exit,
// e.g. "<?php exit(0); ?>" followed by JSON. Double-quoted messages may not
// contain "$" (interpolation can run code).
var exitFirst = regexp.MustCompile(`^(\xef\xbb\xbf)?\s*<\?php\s+(exit|die)\s*(\(\s*(\d+|'[^']*'|"[^"$]*")?\s*\))?\s*(;|\?>)`)

// startsWithExit reports whether the first statement of the file is an
// unconditional exit, ignoring comments before it (e.g.
// "<?php /* Sucuri */ exit(0); ?>"). Only the first PHP block is parsed: what
// follows "?>" is data, not PHP, and may not be valid PHP syntax.
func startsWithExit(data []byte) bool {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	if end := bytes.Index(head, []byte("?>")); end >= 0 {
		head = head[:end+2]
	}
	code, ok := stripComments(head)
	if !ok {
		return exitFirst.Match(data)
	}
	return exitFirst.Match(code)
}

// benignPHP reports whether a PHP file in uploads is a known harmless kind:
// plain text without PHP tags, an access-guard stub, a compiled Twig
// template or a data-only file.
func benignPHP(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClassifySize+1))
	if err != nil {
		return false, err
	}
	if startsWithExit(data) {
		// Data files protected by an exit before anything else (Sucuri, Smush
		// and others keep logs and settings like this): nothing after it runs.
		return true, nil
	}
	if len(data) > maxClassifySize {
		return false, nil
	}
	if !bytes.Contains(data, []byte("<?")) {
		// No opening tag: PHP prints the file as plain text and runs nothing
		// (QuoteUp, for example, drops an index.php that only says
		// "Sorry you don't have access").
		return true, nil
	}
	if isGuardStub(data) {
		return true, nil
	}
	if containsDangerous(data) {
		return false, nil
	}
	return isTwigCache(path, data) || isReduxStub(path, data) || isDataOnly(data), nil
}

// containsDangerous looks for malware constructs in the code, ignoring
// comments (a backtick in a comment is not a shell command). Code that
// cannot be parsed reliably counts as dangerous.
func containsDangerous(data []byte) bool {
	code, ok := stripComments(data)
	return !ok || dangerousPHP.Match(code)
}

// stripComments removes PHP comments while respecting strings, so that a
// "//" inside a string cannot hide the code that follows it. It fails on
// heredocs and unterminated strings or comments.
func stripComments(src []byte) ([]byte, bool) {
	if bytes.Contains(src, []byte("<<<")) {
		return nil, false
	}
	var out bytes.Buffer
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\'' || c == '"':
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				}
			}
			if j >= len(src) {
				return nil, false
			}
			out.Write(src[i : j+1])
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := bytes.Index(src[i+2:], []byte("*/"))
			if end < 0 {
				return nil, false
			}
			i += 2 + end + 1
			out.WriteByte(' ')
		case (c == '#' && !(i+1 < len(src) && src[i+1] == '[')) || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
			// A line comment ends at the newline or at a closing PHP tag.
			j := i
			for j < len(src) && src[j] != '\n' && !(src[j] == '?' && j+1 < len(src) && src[j+1] == '>') {
				j++
			}
			i = j - 1
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes(), true
}

var (
	phpTags    = regexp.MustCompile(`(?i)<\?php|<\?|\?>`)
	whitespace = regexp.MustCompile(`\s+`)
	// guardStatements are what plugins put in index.php files to block
	// directory listing or direct access: exit, a 403 or 404 response
	// (also built from $_SERVER['SERVER_PROTOCOL'], as WPForms does), an
	// ABSPATH check. Matched case-insensitively on the code without spaces.
	guardStatements = regexp.MustCompile(`(?i)^(` +
		// exit/die with a status or a literal message ("<h1>Forbidden</h1>");
		// double-quoted messages may not contain "$" (interpolation).
		`(exit|die)(\((\d*|'[^']*'|"[^"$]*")\))?;|` +
		`header\((\$_server\[['"]server_protocol['"]\]\.)?['"][^'"]*40[34][^'"]*['"](,(true|false))?(,40[34])?\);|` +
		`http_response_code\(40[34]\);|` +
		`defined\(['"]abspath['"]\)(\|\||or)(exit|die)(\(\))?;|` +
		`if\(!defined\(['"]abspath['"]\)\)\{?(exit|die)(\(\))?;\}?` +
		`)*$`)
)

// isGuardStub reports whether a small PHP file only contains comments and
// access-guard statements ("Silence is golden", exit, 403).
func isGuardStub(data []byte) bool {
	if len(data) > 2048 {
		return false
	}
	code, ok := stripComments(data)
	if !ok {
		return false
	}
	return guardStatements.Match(whitespace.ReplaceAll(phpTags.ReplaceAll(code, nil), nil))
}

var twigClass = regexp.MustCompile(`class\s+__TwigTemplate_[0-9a-f]{16,}\s+extends\s+[\\\w]*Template\b`)

// isTwigCache recognises templates compiled by Twig, which plugins such as
// WPML cache under uploads.
func isTwigCache(path string, data []byte) bool {
	return strings.Contains(strings.ToLower(filepath.ToSlash(path)), "twig") && twigClass.Match(data)
}

var (
	words        = regexp.MustCompile(`\$?[A-Za-z_][A-Za-z0-9_]*`)
	allowedChars = regexp.MustCompile(`^[\s$\w\[\]()=>,;+\-.S]*$`)
	dataKeywords = map[string]bool{"array": true, "true": true, "false": true, "null": true}
)

// isDataOnly reports whether a PHP file only assigns literal values to
// variables (e.g. the icon charmap.php that some page builders keep in
// uploads): no function calls other than array(), no includes, no string
// interpolation. Such a file cannot do anything when executed.
func isDataOnly(data []byte) bool {
	code, ok := stripComments(data)
	if !ok {
		return false
	}
	skeleton, ok := stripStrings(phpTags.ReplaceAll(code, nil))
	if !ok {
		return false
	}
	if len(bytes.TrimSpace(skeleton)) == 0 || !allowedChars.Match(skeleton) || bytes.Contains(skeleton, []byte("->")) {
		return false
	}
	locs := words.FindAllIndex(skeleton, -1)
	for _, loc := range locs {
		w := string(skeleton[loc[0]:loc[1]])
		if w[0] == '$' || w == "S" {
			continue
		}
		if !dataKeywords[strings.ToLower(w)] {
			return false
		}
	}
	// Every "(" must belong to array(.
	for i, c := range skeleton {
		if c != '(' {
			continue
		}
		before := bytes.TrimRight(skeleton[:i], " \t\r\n")
		if !bytes.HasSuffix(bytes.ToLower(before), []byte("array")) {
			return false
		}
	}
	return true
}

// stripStrings replaces quoted strings with "S". It fails on constructs that
// can run code inside strings: variables in double quotes and heredocs.
func stripStrings(src []byte) ([]byte, bool) {
	if bytes.Contains(src, []byte("<<<")) {
		return nil, false
	}
	var out bytes.Buffer
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c != '\'' && c != '"' {
			out.WriteByte(c)
			continue
		}
		quote := c
		j := i + 1
		for ; j < len(src); j++ {
			if src[j] == '\\' {
				j++
				continue
			}
			if quote == '"' && src[j] == '$' {
				return nil, false
			}
			if src[j] == quote {
				break
			}
		}
		if j >= len(src) {
			return nil, false // unterminated string
		}
		out.WriteByte('S')
		i = j
	}
	return out.Bytes(), true
}

var reduxClass = regexp.MustCompile(`(?m)^\s*class\s+\w+\s+extends\s+\\?Redux_\w+`)

// isReduxStub recognises the small classes that the Redux Framework writes
// to uploads/redux (customizer controls, extension compatibility shims).
func isReduxStub(path string, data []byte) bool {
	return strings.Contains(filepath.ToSlash(path), "/uploads/redux/") && reduxClass.Match(data)
}

var (
	denyPHP      = regexp.MustCompile(`(?is)<FilesMatch[^>]*php[^>]*>\s*(Order\s+allow,\s*deny\s+)?Deny\s+from\s+all`)
	allowListRe  = regexp.MustCompile(`(?i)<FilesMatch\s+"\^\(([^"]+)\)\$"`)
	allowedEntry = regexp.MustCompile(`[\w.-]+\.php`)
)

// malwareAllowList detects the .htaccess that some malware writes in every
// directory: PHP is denied, then a long list of PHP files is allowed, mixing
// genuine WordPress names with the malware's own. It returns the allowed
// names, or nil when the file does not look like that.
func malwareAllowList(data []byte) []string {
	if !denyPHP.Match(data) {
		return nil
	}
	var names []string
	for _, m := range allowListRe.FindAllSubmatch(data, -1) {
		names = append(names, allowedEntry.FindAllString(string(m[1]), -1)...)
	}
	if len(names) < 15 {
		return nil
	}
	return names
}
