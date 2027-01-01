package checks

import (
	"bytes"
	"regexp"

	"github.com/encodia/wpatrol/internal/findings"
)

// signature identifies malware with high precision. It is checked in two
// steps: a cheap prefilter of plain substrings (every group must have at
// least one substring present), then, if set, a regular expression. Go's
// regular expressions are slow on alternatives without a common prefix, and
// almost all files are rejected by the prefilter.
//
// Unless exact is set, both run on the lower-cased content (PHP function
// names are case insensitive and malware mixes case), so they are written in
// lower case.
type signature struct {
	name   string
	groups [][]string
	re     *regexp.Regexp
	// exact runs on the original content, for markers whose case matters.
	exact bool
	// in says where the signature applies (default: PHP code, in files and
	// in the database).
	in where
	// sev is the severity of a match (default: critical).
	sev findings.Severity
	// fn replaces re when a regular expression would be slow.
	fn func(target []byte) bool
}

// where says what a signature is looked for in.
type where int

const (
	// inPHP: PHP code, in .php files and in database values.
	inPHP where = iota
	// inPage: what PHP files print in the page (spam, scripts), only in
	// .php files: in the database the injection checks look for it.
	inPage
	// inScript: JavaScript, in .js files and in .php files that print it.
	inScript
)

var decodeFuncs = []string{"base64_decode", "gzinflate", "gzuncompress", "gzdecode", "str_rot13", "strrev", "hex2bin", "convert_uudecode"}

var signatures = []signature{
	{
		// WP-VCD spreads through pirated themes and plugins: it injects a
		// block into every theme's functions.php and drops files such as
		// wp-includes/wp-tmp.php and wp-feed.php.
		name:   "WP-VCD malware (spread by pirated themes and plugins)",
		groups: [][]string{{"div_code_name", "theme_temp_setup", "wp_temp_setup", "wp-vcd.php", "wp-tmp.php", "class.theme-modules.php", "class.plugin-modules.php"}},
	},
	{
		name:   "code decoded and executed with eval/assert",
		groups: [][]string{{"eval", "assert"}, decodeFuncs},
		re:     regexp.MustCompile(`\b(eval|assert)\s*\(\s*@?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(`),
	},
	{
		name: "code or commands taken from the request and executed",
		groups: [][]string{
			{"$_get", "$_post", "$_request", "$_cookie", "$_server"},
			{"eval", "assert", "system", "passthru", "exec", "popen", "proc_open", "create_function"},
		},
		re: regexp.MustCompile(`\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|create_function)\s*\(\s*@?(stripslashes\s*\(\s*)?\$_(get|post|request|cookie|server\s*\[\s*['"]http_)`),
	},
	{
		// 'FilesMan' is the default action of the WSO shell; the exact case
		// and the quotes keep words like "FilesManager" out.
		name:   "web shell (file manager / command shell used by attackers)",
		groups: [][]string{{"FilesMan", "b374k", "c99shell", "r57shell", "IndoXploit", "WSO "}},
		re:     regexp.MustCompile(`['"]FilesMan['"]|\bb374k\b|\bc99shell\b|\br57shell\b|IndoXploit|WSO [0-9.]+ shell`),
		exact:  true,
	},
	{
		// "\x65\x76\x61\x6c" is eval, "\x62\x61\x73\x65\x36\x34\x5f" base64_,
		// and so on: legitimate code has no reason to hide these names.
		name: "function names hidden with hex escapes (eval, base64_decode, system...)",
		groups: [][]string{{`\x65\x76\x61\x6c`, `\x61\x73\x73\x65\x72\x74`, `\x62\x61\x73\x65\x36\x34\x5f`,
			`\x67\x7a\x69\x6e\x66\x6c\x61\x74\x65`, `\x73\x79\x73\x74\x65\x6d`, `\x73\x68\x65\x6c\x6c\x5f\x65\x78\x65\x63`}},
	},
	{
		// @include "\057home\057..." loads a file whose path is escaped so
		// that it cannot be found by searching for it.
		name:   "include of a hidden (escaped) path",
		groups: [][]string{{"@"}, {"include", "require"}, {`\`}},
		re:     regexp.MustCompile(`@\s*(include|require)(_once)?\s*\(?\s*["']\\(x[0-9a-f]{2}|[0-7]{3})`),
	},

	// JavaScript injected into scripts and pages.
	{
		// NDSW/NDSJ appends an obfuscated loader to every .js file of a
		// site: "if(typeof ndsw===undefined){… HttpClient …}".
		name:   "NDSW/NDSJ JavaScript malware (loader appended to scripts)",
		groups: [][]string{{"ndsw", "ndsj", "ndsx"}, {"httpclient"}},
		re:     regexp.MustCompile(`\bnds[wjx]\s*={2,3}|typeof\s+nds[wjx]\b`),
		in:     inScript,
	},
	{
		// Balada Injector and its kin hide the address of their scripts as
		// character codes: 104,116,116,112 is "http", 0x68,0x74,0x74,0x70
		// too.
		name:   "web address hidden as character codes (Balada Injector and similar)",
		groups: [][]string{{"fromcharcode"}},
		re:     regexp.MustCompile(`fromcharcode\s*\(\s*(104\s*,\s*116\s*,\s*116\s*,\s*112|0x68\s*,\s*0x74\s*,\s*0x74\s*,\s*0x70)\b`),
		in:     inScript,
	},
	{
		// The same in PHP: chr(104).chr(116).chr(116).chr(112).
		name:   "web address hidden as character codes (Balada Injector and similar)",
		groups: [][]string{{"chr(104"}},
		re:     regexp.MustCompile(`chr\(104\)\s*\.\s*chr\s*\(\s*116\s*\)\s*\.\s*chr\s*\(\s*116\s*\)\s*\.\s*chr\s*\(\s*112\s*\)`),
		in:     inScript,
	},
	{
		// "<script" encoded in base64 and decoded where it is printed.
		name:   "script tag hidden in base64",
		groups: [][]string{{"PHNjcmlwd"}},
		re:     regexp.MustCompile(`(base64_decode|atob)\s*\(\s*['"]PHNjcmlwd`),
		exact:  true,
		in:     inScript,
	},
	{
		name:   "obfuscated JavaScript executed with eval (eval of atob, unescape, fromCharCode)",
		groups: [][]string{{"eval"}, {"atob", "unescape", "decodeuricomponent", "fromcharcode"}},
		re:     regexp.MustCompile(`eval\s*\(\s*(window\.)?(atob|unescape|decodeuricomponent|string\.fromcharcode)\s*\(`),
		in:     inScript,
	},
	{
		name:   "script loaded from an IP address",
		groups: [][]string{{"<script", "createelement"}, {"//"}},
		fn:     scriptFromIP,
		in:     inScript,
		sev:    findings.High,
	},
	// SEO spam.
	{
		// Pages that show spam to search engines only: the user agent is
		// checked for Googlebot and the spam fetched from another site.
		name:   "SEO spam shown to search engines only (cloaking)",
		groups: [][]string{{"googlebot"}, {"http_user_agent"}, {"file_get_contents", "curl_init", "wp_remote_get", "fopen"}, {"http://", "https://"}},
		fn:     cloaking,
		in:     inPage,
	},
	{
		name:   "hidden links to spam sites (pharmacy, casino, loans)",
		groups: [][]string{{"<a "}, {"display:none", "display: none", "left:-", "left: -", "font-size:0", "font-size: 0"}, {"viagra", "cialis", "levitra", "casino", "payday", "porn", "replica", "escort", "gacor", "togel", "sbobet", "bokep"}},
		re:     regexp.MustCompile(`(display\s*:\s*none|left\s*:\s*-\d{3,}px|font-size\s*:\s*0[^.\d])[^<]{0,200}>[\s\S]{0,300}<a [^>]*href[^>]*>[^<]{0,100}(viagra|cialis|levitra|casino|payday|porn|replica|escort|gacor|togel|sbobet|bokep)`),
		in:     inPage,
		sev:    findings.High,
	},
	{
		// The gambling spam of recent years ("slot gacor", "judi online")
		// has words that legitimate sites never print.
		name:   "gambling spam (slot gacor, judi online, togel)",
		groups: [][]string{{"slot gacor", "judi online", "togel", "sbobet", "situs slot", "slot88", "rtp slot", "bokep"}},
		re:     regexp.MustCompile(`(slot gacor|judi online|\btogel\b|sbobet|situs slot|slot88|rtp slot|bokep)[\s\S]{1,1000}?(slot gacor|judi online|\btogel\b|sbobet|situs slot|slot88|rtp slot|bokep|maxwin)`),
		in:     inPage,
		sev:    findings.High,
	},
}

var reRemoteFetch = regexp.MustCompile(`(file_get_contents|curl_init|wp_remote_get|fopen)\s*\(\s*['"]https?://`)

// cloaking finds a page fetched from another site next to a check of the
// user agent for Googlebot. All of these appear in legitimate libraries
// too, far apart: device detection libraries list Googlebot among
// hundreds of user agents and may fetch geolocation services.
func cloaking(lower []byte) bool {
	for _, loc := range reRemoteFetch.FindAllIndex(lower, 100) {
		near := lower[max(0, loc[0]-cloakingNear):min(len(lower), loc[1]+cloakingNear)]
		// The user agent is often read once at the top of the file.
		before := lower[max(0, loc[0]-cloakingUA):min(len(lower), loc[1]+cloakingNear)]
		if bytes.Contains(near, []byte("googlebot")) && bytes.Contains(before, []byte("http_user_agent")) {
			return true
		}
	}
	return false
}

// Distances, in bytes, from the fetch: of the Googlebot check and of the
// user agent.
const (
	cloakingNear = 600
	cloakingUA   = 2000
)

var (
	reIPAddress = regexp.MustCompile(`//\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]`)
	reScriptSrc = regexp.MustCompile(`(<script[^>]+src\s*=\s*|\.src\s*=\s*)["']?(https?:)?$`)
)

// scriptFromIP finds a script whose address is an IP address: the address
// is searched first (a literal start is fast), then what precedes it.
func scriptFromIP(lower []byte) bool {
	for _, loc := range reIPAddress.FindAllIndex(lower, 100) {
		before := lower[max(0, loc[0]-200):loc[0]]
		if reScriptSrc.Match(before) {
			return true
		}
	}
	return false
}

// appendedName is the finding of appendedObfuscation.
const appendedName = "obfuscated code appended to the end of a script (typical of injections)"

// obfuscationMarkers start obfuscated code: javascript-obfuscator names,
// Dean Edwards' packer, eval of base64. JavaScript is case sensitive.
var obfuscationMarkers = [][]byte{[]byte("_0x"), []byte("eval(function(p,a,c,k,e,"), []byte("eval(atob(")}

// appendedObfuscation recognises obfuscated code added at the end of a
// clean script: injections append themselves to files, while scripts
// obfuscated by their authors are obfuscated from the start.
func appendedObfuscation(data []byte) string {
	if len(data) < 2048 {
		return ""
	}
	first := -1
	for _, m := range obfuscationMarkers {
		if i := bytes.Index(data, m); i >= 0 && (first < 0 || i < first) {
			first = i
		}
	}
	if first < 0 || first < len(data)/2 || first < 1024 {
		return ""
	}
	tail := data[first:]
	// One name is not obfuscation; packed code is one call.
	if !bytes.HasPrefix(tail, []byte("eval(")) && len(reObfuscatorName.FindAllIndex(tail, 10)) < 10 {
		return ""
	}
	return appendedName
}

// matchSignature returns the name of the first PHP signature found in data,
// or "" when there is none. It is used for database values.
func matchSignature(data []byte) string {
	return match(data, inPHP)
}

// matchPHPFile looks for every kind of signature in a .php file.
func matchPHPFile(data []byte) string {
	if name := match(data, inPHP, inPage, inScript); name != "" {
		return name
	}
	return skimmer(data)
}

// matchJSFile looks for injected JavaScript in a .js file.
func matchJSFile(data []byte) string {
	if name := match(data, inScript); name != "" {
		return name
	}
	if name := skimmer(data); name != "" {
		return name
	}
	return appendedObfuscation(data)
}

const skimmerName = "credit card skimmer (obfuscated code reading card fields)"

var (
	reObfuscatorName = regexp.MustCompile(`_0x[0-9a-f]{4,6}`)
	reCardField      = regexp.MustCompile(`(?i)card[-_]?number|cc[-_]?(number|num)\b|\bcvv\b|\bcvc\b|card[-_]?cvc|exp(iry|iration)?[-_]?date`)
	reExfiltration   = regexp.MustCompile(`(?i)new\s+image\s*\(|sendbeacon\s*\(|new\s+websocket\s*\(`)
)

// skimmer recognises the skimmers of checkout pages: code obfuscated with
// javascript-obfuscator (names like _0x1a2b3c by the dozen) that mentions
// card fields and sends data out with an image or a beacon. Payment
// plugins read card fields too, but in plain code.
func skimmer(data []byte) string {
	if len(reObfuscatorName.FindAllIndex(data, 10)) < 10 || !reCardField.Match(data) || !reExfiltration.Match(data) {
		return ""
	}
	return skimmerName
}

// signatureSeverity is the severity of a signature found by its name.
func signatureSeverity(name string) findings.Severity {
	for _, s := range signatures {
		if s.name == name {
			if s.sev == findings.Info {
				return findings.Critical
			}
			return s.sev
		}
	}
	if name == appendedName {
		return findings.High
	}
	return findings.Critical
}

func match(data []byte, kinds ...where) string {
	lower := bytes.ToLower(data)
	for _, s := range signatures {
		wanted := false
		for _, k := range kinds {
			wanted = wanted || s.in == k
		}
		if !wanted {
			continue
		}
		target := lower
		if s.exact {
			target = data
		}
		if !prefilter(target, s.groups) {
			continue
		}
		if s.fn != nil {
			if s.fn(target) {
				return s.name
			}
			continue
		}
		if s.re == nil || s.re.Match(target) {
			return s.name
		}
	}
	return ""
}

func prefilter(data []byte, groups [][]string) bool {
	for _, g := range groups {
		found := false
		for _, lit := range g {
			if bytes.Contains(data, []byte(lit)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
