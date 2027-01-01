package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/encodia/wpatrol/internal/discovery"
	"github.com/encodia/wpatrol/internal/findings"
)

// The .htaccess files of a compromised site are written by the attacker, who
// can read this code: what they cost to read, and how much of a report they
// can fill, is limited, and their regular expressions are never run.
const (
	// maxHtaccess is above real files, long lists of blocked addresses
	// included. Of a larger one only the beginning and the end are read,
	// and the rest is reported as not checked.
	maxHtaccess = 1 << 20
	// maxHtaccessThreats, maxShown and maxHtaccessMessage cap the directives
	// described for one file, each value quoted, and the whole message: a
	// long one would push the other findings out of a notification.
	maxHtaccessThreats = 3
	maxShown           = 60
	maxHtaccessMessage = 400
	// maxPatternBytes and maxPatternSteps cap the analysis of the patterns of
	// file names in one file.
	maxPatternBytes = 64 << 10
	maxPatternSteps = 20000
)

// htaccessThreat is a dangerous directive of an .htaccess file.
type htaccessThreat struct {
	// message describes the directive.
	message string
	// host is where a redirect leads ("" for other directives): the parser
	// does not know the site's own addresses.
	host string
	// unclear: the redirect has a condition on the visitors that could not
	// be understood.
	unclear bool
}

// openHtaccess opens an .htaccess file, following a link as Apache does. It
// returns nil when there is none, or nothing to read in it.
func openHtaccess(path string) (*os.File, os.FileInfo, error) {
	// Not opened at all when it is a device or a pipe. It may be replaced
	// before the open, which therefore does not block, and is checked again.
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err = f.Stat()
	// The files of /proc have size 0, and reading some of them waits forever.
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// readHtaccess reads an open file of size bytes. When it is larger than
// maxHtaccess it returns both what it read and an error.
func readHtaccess(f *os.File, size int64) ([]byte, error) {
	if size <= maxHtaccess {
		return io.ReadAll(io.LimitReader(f, size))
	}
	const half = maxHtaccess / 2
	buf := make([]byte, maxHtaccess+1)
	if _, err := io.ReadFull(f, buf[:half]); err != nil {
		return nil, err
	}
	buf[half] = '\n'
	if _, err := f.ReadAt(buf[half+1:], size-half); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf, fmt.Errorf("larger than %s, only its beginning and end were read", humanSize(maxHtaccess))
}

// htaccessVerdict is what was found in an .htaccess file (zero: nothing).
type htaccessVerdict struct {
	severity findings.Severity
	// allowList: the file is the one recognised by malwareAllowList.
	allowList bool
	// threats describes the dangerous directives ("" = none).
	threats string
	// enablesPHP: a directive hands files to PHP, whatever their extension.
	enablesPHP bool
	// key tells these threats from others: the directives, in any order.
	key string
	// err is why the file was not read, or not entirely.
	err error
}

// htaccessReviewer judges the .htaccess files of a site.
type htaccessReviewer struct {
	ctx     context.Context
	webRoot string
	// ownHosts returns the hosts of the site, and whether they are all
	// known. It is called only when a redirect needs it.
	ownHosts func() ([]string, bool)
	// seen keeps the verdicts by file: many links can lead to one.
	seen map[fileKey]htaccessVerdict
	// gaps are the files not read, or not entirely.
	gaps []string
}

func newHtaccessReviewer(ctx context.Context, env *Env, site discovery.Site) *htaccessReviewer {
	hosts := &siteHosts{}
	if env != nil && env.hosts != nil {
		hosts = env.hosts
	}
	return &htaccessReviewer{
		ctx: ctx, webRoot: site.WebRoot,
		ownHosts: func() ([]string, bool) { return hosts.get(ctx, site) },
		seen:     map[fileKey]htaccessVerdict{},
	}
}

// review reads and judges a file. What could not be read is kept in gaps.
func (r *htaccessReviewer) review(path string) htaccessVerdict {
	v := r.verdict(path)
	if v.err != nil {
		reason := v.err
		var pe *fs.PathError
		if errors.As(reason, &pe) {
			reason = pe.Err
		}
		// The path from the web root does not change at every deployment.
		if rel, err := filepath.Rel(r.webRoot, path); err == nil {
			path = rel
		}
		r.gaps = append(r.gaps, fmt.Sprintf("%s (%v)", shownN(path, 200), reason))
	}
	return v
}

func (r *htaccessReviewer) verdict(path string) htaccessVerdict {
	f, info, err := openHtaccess(path)
	if f == nil {
		return htaccessVerdict{err: err}
	}
	defer f.Close()
	key := fileKeyOf(info)
	if v, ok := r.seen[key]; ok && key.Ino != 0 {
		return v
	}
	data, err := readHtaccess(f, info.Size())
	v := htaccessVerdict{allowList: malwareAllowList(data) != nil, err: err}
	v.threats, v.key, v.severity, v.enablesPHP = r.threats(data)
	if v.allowList {
		v.severity = findings.Critical
	}
	r.seen[key] = v
	return v
}

// gap describes the files that were not checked ("" = none).
func (r *htaccessReviewer) gap() string {
	if len(r.gaps) == 0 {
		return ""
	}
	const max = 3
	msg := ".htaccess not checked entirely: " + strings.Join(r.gaps[:min(max, len(r.gaps))], ", ")
	if more := len(r.gaps) - max; more > 0 {
		msg += fmt.Sprintf(" and %d more", more)
	}
	return msg
}

// threats describes the dangerous directives of a file, leaving out the
// redirects to the site itself ("" = none). key, enablesPHP: see htaccessVerdict.
func (r *htaccessReviewer) threats(data []byte) (message, key string, sev findings.Severity, enablesPHP bool) {
	var msgs, keys []string
	sev = findings.Info
	seen := map[string]bool{}
	list, enablesPHP := htaccessThreats(data)
	for _, t := range list {
		if seen[t.message] {
			continue
		}
		seen[t.message] = true
		msg, s := t.message, findings.High
		if t.unclear {
			s = findings.Medium
		}
		if t.host != "" && !strings.ContainsAny(t.host, "%$") {
			own, complete := r.ownHosts()
			if r.ctx.Err() != nil || sameSite(t.host, own) {
				continue
			}
			if !complete {
				msg += ", unless it is this site: its own address could not be read"
				s = findings.Medium
			}
		}
		sev = max(sev, s)
		msgs = append(msgs, msg)
		keys = append(keys, t.message)
	}
	if len(msgs) == 0 {
		return "", "", findings.Info, enablesPHP
	}
	sort.Strings(keys)
	key = findings.Fingerprint(keys...)
	if more := len(msgs) - maxHtaccessThreats; more > 0 {
		msgs = append(msgs[:maxHtaccessThreats], fmt.Sprintf("%d more dangerous directives", more))
	}
	message = truncate(strings.Join(msgs, "; "), maxHtaccessMessage) + htaccessNote + "but this one is "
	if sev == findings.High {
		return message + "a sign of compromise all the same", key, sev, enablesPHP
	}
	return message + "worth checking all the same", key, sev, enablesPHP
}

// htaccessNote ends the description of the threats in a message.
const htaccessNote = ". nginx ignores .htaccess files, "

// htaccessHit is a file with something to report.
type htaccessHit struct {
	path    string
	verdict htaccessVerdict
	message string
}

// reportHtaccess returns a finding for each file, except that the ones of
// the allow-list malware, which writes them in every directory, share one:
// one describes a single file, many is the format for their number.
func reportHtaccess(hits []htaccessHit, base findings.Finding, one, many string) []findings.Finding {
	sort.Slice(hits, func(i, j int) bool { return hits[i].path < hits[j].path })
	var out, lists []findings.Finding
	extra := "" // what the first of the allow-list files with other threats does
	for _, h := range hits {
		f := base
		f.Path, f.Severity, f.Message = h.path, h.verdict.severity, h.message
		k := htaccessKind.plus(h.verdict.key)
		if h.verdict.enablesPHP {
			k = k.plus("enables php")
		}
		what, _, _ := strings.Cut(h.message, htaccessNote)
		first, _, more := strings.Cut(what, "; ")
		reason := truncate(first, 200) + "."
		if more {
			reason += " It is not the only one."
		}
		f = k.because(reason).of(f)
		if !h.verdict.allowList {
			out = append(out, f)
			continue
		}
		if extra == "" && h.verdict.threats != "" {
			extra = "; " + h.verdict.threats
		}
		lists = append(lists, f)
	}
	// The last ones may be left out: the most serious come first.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	if len(out) > maxDetailed {
		base.Severity = out[maxDetailed].Severity
	}
	out = capFindings(out, base, "more .htaccess files with dangerous directives")
	if len(lists) == 0 {
		return out
	}
	lists[0].Message = one + extra
	lists[0] = htaccessList.of(lists[0])
	if len(lists) > 1 {
		lists[0].Message = fmt.Sprintf(many, len(lists)) + extra
	}
	return append(lists[:1:1], out...)
}

// siteHosts remembers the hosts of the sites during a run, for the checks
// that judge .htaccess files: an unreachable database is tried only once.
// Sites are checked one at a time.
type siteHosts struct {
	known map[string]knownHosts
}

type knownHosts struct {
	hosts []string
	// complete is false when some addresses could not be read.
	complete bool
}

func (c *siteHosts) get(ctx context.Context, site discovery.Site) ([]string, bool) {
	k, ok := c.known[site.WebRoot]
	if !ok {
		k.hosts, k.complete = lookupHosts(ctx, site)
		if ctx.Err() == nil {
			if c.known == nil {
				c.known = map[string]knownHosts{}
			}
			c.known[site.WebRoot] = k
		}
	}
	return k.hosts, k.complete
}

// lookupHosts returns the hosts of a site: the one of WP_HOME, or the ones in
// the database, which a network needs in any case (its sites can have their
// own domains). It also reports whether none is missing.
func lookupHosts(ctx context.Context, site discovery.Site) (hosts []string, complete bool) {
	add := func(address string) {
		if u, err := url.Parse(strings.TrimSpace(address)); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
	}
	home, network := configuredHome(site)
	add(home)
	if len(hosts) > 0 && !network {
		return hosts, true
	}
	urls, err := SiteURLs(ctx, site)
	for _, u := range urls {
		add(u)
	}
	return hosts, err == nil && len(hosts) > 0
}

// sameSite reports whether a redirect to host stays on the site: one of its
// domains, www, m. or another subdomain, or the domain above it.
func sameSite(host string, own []string) bool {
	norm := func(h string) string {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		for _, p := range []string{"www.", "m.", "mobile."} {
			h = strings.TrimPrefix(h, p)
		}
		return h
	}
	host = norm(host)
	for _, o := range own {
		if o = norm(o); host == "" || o == "" {
			continue
		}
		if host == o || strings.HasSuffix(host, "."+o) ||
			(strings.Contains(host, ".") && strings.HasSuffix(o, "."+host)) {
			return true
		}
	}
	return false
}

// htaccessSpace separates words in Apache (isspace).
const htaccessSpace = " \t\v\f\r\n"

// What a condition says about the visitors it lets through.
const (
	anyVisitor = iota
	// unclearVisitor: it concerns where they come from, or their browser,
	// in a way that could not be understood.
	unclearVisitor
	// searchVisitor: it names a search engine.
	searchVisitor
)

// htaccessScope is the state of the parser in a section of the file.
type htaccessScope struct {
	name string
	// phpOnly: only PHP files are concerned.
	phpOnly bool
	// visitors is the condition of the enclosing <If> sections, and
	// elseVisitors the one of an <Else> that follows.
	visitors, elseVisitors int
	// conds are the RewriteCond waiting for a RewriteRule; consumed: there
	// was one in this section.
	conds    rewriteConds
	consumed bool
}

// rewriteConds sums up the RewriteCond lines before a RewriteRule.
type rewriteConds struct {
	visitors int
	// hostCapture: %1 is the whole host of the request, except for www.
	hostCapture bool
	// or: one of them has the OR flag; literal: one of them tests a text
	// written in the file, which %1 may then hold.
	or, literal bool
}

func (c *rewriteConds) add(test, pattern, flags string) {
	c.visitors = max(c.visitors, condVisitors(test, pattern))
	c.or = c.or || orFlag.MatchString(flags)
	c.literal = c.literal || literalTest.MatchString(variable.ReplaceAllString(test, ""))
	if !strings.HasPrefix(pattern, "!") { // a negated one captures nothing
		c.hostCapture = hostTest.MatchString(test) && wholeHost.MatchString(pattern)
	}
}

// merge adds the conditions left by an inner section. Whether Apache reads
// that section is unknown, so a rule in it does not cancel those before it.
func (c *rewriteConds) merge(inner rewriteConds) {
	c.visitors = max(c.visitors, inner.visitors)
	c.or, c.literal = c.or || inner.or, c.literal || inner.literal
	c.hostCapture = c.hostCapture && inner.hostCapture
}

// htaccessThreats returns the directives of an .htaccess file that run a
// hidden PHP file on every request, run PHP in files that are not PHP, or
// send elsewhere only the visitors of search engines (or their crawlers).
// enablesPHP: one of them names PHP as the handler of some files, PHP files
// included.
func htaccessThreats(data []byte) (out []htaccessThreat, enablesPHP bool) {
	scopes := []htaccessScope{{}}
	var names fileNames
	add := func(format string, args ...any) {
		out = append(out, htaccessThreat{message: fmt.Sprintf(format, args...)})
	}
	handler := func(directive, value string, phpOnly func() bool) {
		if l := strings.ToLower(value); strings.Contains(l, "php") || strings.Contains(l, "x-httpd") {
			enablesPHP = true
		}
		if runsPHP(directive, value) && !phpOnly() {
			add(".htaccess runs as PHP files that are not PHP (%s): a way to hide code in files that do not look like PHP", shown(value))
		}
	}
	redirect := func(host string, visitors int) {
		switch {
		case host == "" || visitors == anyVisitor:
		case visitors == searchVisitor:
			out = append(out, htaccessThreat{host: host,
				message: fmt.Sprintf(".htaccess sends only the visitors or the crawlers of search engines to another site (%s)", shown(host))})
		default:
			out = append(out, htaccessThreat{host: host, unclear: true,
				message: fmt.Sprintf(".htaccess sends some visitors to another site (%s), with a condition on where they come from, or on their browser, that could not be understood", shown(host))})
		}
	}
	for line := range htaccessLines(string(data)) {
		current := &scopes[len(scopes)-1]
		// The name may be in quotes too, also of a section.
		name, rest := nextArg(line, false)
		name = strings.ToLower(name)
		if strings.HasPrefix(name, "</") {
			if len(scopes) > 1 && current.name == strings.TrimSuffix(name[2:], ">") {
				parent := &scopes[len(scopes)-2]
				if current.consumed {
					parent.conds.merge(current.conds)
				} else {
					parent.conds = current.conds
				}
				scopes = scopes[:len(scopes)-1]
			}
			continue
		}
		if strings.HasPrefix(name, "<") {
			arg := rest
			if i := strings.LastIndexByte(rest, '>'); i >= 0 {
				arg = rest[:i] // Apache ignores what follows
			}
			scope := *current
			scope.name, scope.elseVisitors, scope.consumed = strings.TrimSuffix(name[1:], ">"), anyVisitor, false
			args := splitArgs(arg, false)
			switch scope.name {
			case "files":
				if len(args) > 1 && args[0] == "~" {
					scope.phpOnly = scope.phpOnly || names.onlyPHP(args[1])
				} else if len(args) > 0 {
					scope.phpOnly = scope.phpOnly || isPHPExtension(strings.TrimRight(args[0], "*?"))
				}
			case "filesmatch":
				scope.phpOnly = scope.phpOnly || len(args) > 0 && names.onlyPHP(args[0])
			case "if", "elseif":
				expr := strings.Trim(arg, `"'`+htaccessSpace)
				if m := fileTest.FindStringSubmatch(expr); m != nil {
					scope.phpOnly = scope.phpOnly || names.onlyPHP(m[1])
				}
				is, otherwise := exprVisitors(expr)
				if scope.name == "elseif" {
					otherwise = max(otherwise, current.elseVisitors)
				}
				current.elseVisitors = otherwise
				scope.visitors = max(scope.visitors, is)
			case "else":
				scope.visitors = max(scope.visitors, current.elseVisitors)
			}
			scopes = append(scopes, scope)
			continue
		}

		switch name {
		case "php_value", "php_admin_value":
			args := splitArgs(rest, false)
			if len(args) < 2 {
				continue
			}
			if k := strings.ToLower(args[0]); (k == "auto_prepend_file" || k == "auto_append_file") && !harmlessPrepend(args[1]) {
				add("%s in .htaccess runs %s on every request: check that it is yours (a known way to keep malware running)", k, shown(args[1]))
			}
		case "addhandler", "addtype":
			args := splitArgs(rest, false)
			if len(args) < 2 {
				continue
			}
			var exts []string
			for _, e := range args[1:] {
				if e = "." + strings.TrimPrefix(e, "."); !isPHPExtension(e) && len(exts) < 4 {
					exts = append(exts, shown(e))
				}
			}
			if len(exts) == 4 {
				exts[3] = "…"
			}
			handler(name, args[0], func() bool { return true })
			if len(exts) > 0 && runsPHP(name, args[0]) {
				add(".htaccess runs as PHP the files with extension %s: a way to hide code in files that do not look like PHP", strings.Join(exts, ", "))
			}
		case "sethandler", "forcetype":
			if args := splitArgs(rest, false); len(args) > 0 {
				handler(name, args[0], func() bool { return current.phpOnly })
			}
		case "rewritecond":
			if args := splitArgs(rest, true); len(args) >= 2 {
				current.conds.add(args[0], args[1], strings.Join(args[2:min(3, len(args))], ""))
			}
		case "rewriterule":
			args := splitArgs(rest, true)
			if len(args) >= 2 {
				flags := ""
				if len(args) > 2 {
					flags = args[2] // Apache ignores what follows
				}
				elsewhere, handlers := ruleFlags(flags)
				for _, h := range handlers {
					handler("addtype", h, func() bool { return current.phpOnly || !strings.HasPrefix(args[0], "!") && names.onlyPHP(args[0]) })
				}
				if !elsewhere {
					redirect(externalHost(unescape.ReplaceAllString(args[1], "$1"), current.conds),
						max(current.visitors, current.conds.visitors))
				}
			}
			current.conds, current.consumed = rewriteConds{}, true
		case "redirect", "redirectmatch", "redirecttemp", "redirectpermanent":
			if args := splitArgs(rest, false); len(args) > 0 {
				redirect(externalHost(args[len(args)-1], rewriteConds{}), current.visitors)
			}
		}
	}
	return out, enablesPHP
}

// htaccessLines yields the directives of the file as Apache reads them: a
// backslash at the end joins the next line, also after a comment, and a NUL
// ends the line.
func htaccessLines(src string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		var joined strings.Builder
		for more := true; more; {
			var line string
			line, src, more = strings.Cut(src, "\n")
			line, _, _ = strings.Cut(line, "\x00")
			line = strings.TrimSuffix(line, "\r")
			if more && strings.HasSuffix(line, `\`) {
				joined.WriteString(line[:len(line)-1])
				continue
			}
			joined.WriteString(line)
			full := strings.Trim(joined.String(), htaccessSpace)
			joined.Reset()
			if full != "" && full[0] != '#' && !yield(full) {
				return
			}
		}
	}
}

// nextArg returns the first argument of s, which spaces or quotes end, and
// the rest. Backslashes are kept: most arguments are regular expressions.
// mod_rewrite has its own rules (rewrite): a backslash only protects a
// space, whatever is before it.
func nextArg(s string, rewrite bool) (arg, rest string) {
	isSpace := func(c byte) bool { return strings.IndexByte(htaccessSpace, c) >= 0 }
	s = strings.TrimLeft(s, htaccessSpace)
	var quote byte
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		quote, s = s[0], s[1:]
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (!rewrite || isSpace(s[i+1])) {
			i++
			continue
		}
		if quote != 0 && s[i] == quote || quote == 0 && isSpace(s[i]) {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

func splitArgs(s string, rewrite bool) []string {
	var args []string
	for s = strings.TrimLeft(s, htaccessSpace); s != ""; s = strings.TrimLeft(s, htaccessSpace) {
		var arg string
		arg, s = nextArg(s, rewrite)
		args = append(args, arg)
	}
	return args
}

// firewallLoaders are the files that firewall plugins run before every
// request with auto_prepend_file, with the end of their directory.
var firewallLoaders = map[string]string{
	"wordfence-waf.php":  "",
	"aios-bootstrap.php": "", // All In One WP Security
	"ninjafirewall.php":  "/nfwlog",
}

// streamWrapper is phar://, php://, data:… (one letter: a Windows drive).
var streamWrapper = regexp.MustCompile(`^[a-z][a-z0-9+.-]+:`)

// harmlessPrepend recognises the values of auto_prepend_file that turn it
// off, and the loaders of known firewalls, unless they are where every user
// of the server, or a visitor, can write.
func harmlessPrepend(value string) bool {
	v := strings.ToLower(strings.Trim(value, htaccessSpace))
	if v == "" || v == "none" {
		return true
	}
	if streamWrapper.MatchString(v) {
		return false
	}
	v = path.Clean(v)
	dir, ok := firewallLoaders[path.Base(v)]
	if !ok || !strings.HasSuffix(path.Dir(v), dir) {
		return false
	}
	for _, p := range []string{"/tmp/", "/var/tmp/", "/dev/", "/proc/"} {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	return !strings.Contains(v, "/uploads/")
}

var phpScript = regexp.MustCompile(`php\d*-script`)

// runsPHP reports whether a handler, or the type of AddType and ForceType,
// hands files to PHP. Types such as text/x-php only label a download, and
// the -source handlers show the code.
func runsPHP(directive, handler string) bool {
	h := strings.ToLower(handler)
	if strings.HasSuffix(h, "-source") {
		return false
	}
	if directive == "addtype" || directive == "forcetype" {
		return strings.Contains(h, "x-httpd-") && strings.Contains(h, "php") || strings.Contains(h, "lsphp") ||
			strings.HasPrefix(h, "proxy:") && strings.Contains(h, "php") || phpScript.MatchString(h)
	}
	return strings.Contains(h, "php")
}

// phpExtension also covers the versions of hosting panels (.php81).
var phpExtension = regexp.MustCompile(`(?i)\.(php|phtml|pht|phar|phps)\d*$`)

func isPHPExtension(name string) bool { return phpExtension.MatchString(name) }

// fileNames analyses the patterns of file names of one .htaccess, within a
// budget. They are parsed, not run.
type fileNames struct{ bytes, steps int }

// costly patterns take long to parse: a few bytes stand for large sets.
var costly = regexp.MustCompile(`[^\x00-\x7f]|\\[pPQ]|\\x\{`)

// onlyPHP reports whether every name matched by a regular expression ends
// with a PHP extension. A pattern that is not understood does not.
func (n *fileNames) onlyPHP(pattern string) bool {
	n.bytes += len(pattern)
	if n.bytes > maxPatternBytes || len(pattern) > 4096 || costly.MatchString(pattern) {
		return false
	}
	// Without the lookarounds, which Go does not support, it matches more.
	pattern, _ = cutGroups(pattern, lookaround)
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	ends, ok := n.endings(re, []string{""})
	return ok && !slices.ContainsFunc(ends, func(e string) bool { return !isPHPExtension(e) })
}

// endings returns how the names matched by re followed by one of after can
// end, from the last dot. It fails when they are too many, or anything.
// Anchors do not count: \.php also matches x.php.jpg, but it is common in
// legitimate files.
func (n *fileNames) endings(re *syntax.Regexp, after []string) ([]string, bool) {
	if n.steps++; n.steps > maxPatternSteps || len(after) > 200 {
		return nil, false
	}
	if !slices.ContainsFunc(after, func(e string) bool { return !strings.HasPrefix(e, ".") }) {
		return after, true // what comes before does not matter
	}
	// prepend puts each character in front of the endings that have no dot yet.
	prepend := func(after []string, chars ...rune) ([]string, bool) {
		var out []string
		for _, a := range after {
			if strings.HasPrefix(a, ".") {
				out = append(out, a)
				continue
			}
			if len(a) > 10 || len(chars) == 0 {
				return nil, false
			}
			for _, c := range chars {
				out = append(out, string(c)+a)
			}
		}
		slices.Sort(out)
		return slices.Compact(out), true
	}
	// repeat is re.Sub[0] from lo to hi times.
	repeat := func(lo, hi int) ([]string, bool) {
		var out []string
		ok := true
		for i := 0; ; i++ {
			if i >= lo {
				out = append(out, after...)
			}
			if i == hi {
				return out, true
			}
			if after, ok = n.endings(re.Sub[0], after); !ok {
				return nil, false
			}
		}
	}
	ok := true
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return after, true
	case syntax.OpLiteral:
		for i := len(re.Rune) - 1; i >= 0 && ok; i-- {
			after, ok = prepend(after, unicode.ToLower(re.Rune[i]))
		}
		return after, ok
	case syntax.OpCharClass:
		var chars []rune
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				l := unicode.ToLower(c)
				if l >= '0' && l <= '9' {
					l = '0' // one digit is as good as another
				}
				if !slices.Contains(chars, l) {
					chars = append(chars, l)
				}
				if len(chars) > 10 {
					return prepend(after)
				}
			}
		}
		return prepend(after, chars...)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		// .php$ without the backslash is a common slip.
		return prepend(after, '.')
	case syntax.OpCapture:
		return n.endings(re.Sub[0], after)
	case syntax.OpConcat:
		for i := len(re.Sub) - 1; i >= 0 && ok; i-- {
			after, ok = n.endings(re.Sub[i], after)
		}
		return after, ok
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			e, ok := n.endings(sub, after)
			if !ok {
				return nil, false
			}
			out = append(out, e...)
		}
		return out, true
	case syntax.OpQuest:
		return repeat(0, 1)
	case syntax.OpStar:
		return repeat(0, 2)
	case syntax.OpPlus:
		return repeat(1, 3)
	case syntax.OpRepeat:
		hi := re.Max
		if hi < 0 || hi > re.Min+2 {
			hi = re.Min + 2
		}
		return repeat(re.Min, hi)
	}
	return nil, false
}

// cutGroups takes out of a pattern the groups whose start matches, such as
// the (?!…) lookaheads, and returns them apart.
func cutGroups(p string, start *regexp.Regexp) (kept, groups string) {
	var out, cut strings.Builder
	depth := 0 // parentheses open inside a group taken out
	// Without the end of a class, those that follow have none either: looking
	// for it each time would take forever on a long line.
	classes := true
	for i := 0; i < len(p); {
		n, closes := 1, false
		switch rest := p[i:]; {
		case p[i] == '\\':
			n = min(2, len(rest))
		case p[i] == '[' && classes:
			n = classLen(rest)
			classes = n > 1
		case depth > 0 && p[i] == '(':
			depth++
		case depth > 0 && p[i] == ')':
			depth--
			closes = depth == 0
		case depth == 0 && start.MatchString(rest[:min(4, len(rest))]):
			depth = 1
		}
		if depth > 0 || closes {
			cut.WriteString(p[i : i+n])
		} else {
			out.WriteString(p[i : i+n])
		}
		i += n
	}
	return out.String(), cut.String()
}

// classLen returns the length of the character class at the start of p (1
// when it does not end: the bracket alone).
func classLen(p string) int {
	i := 1
	if i < len(p) && p[i] == '^' {
		i++
	}
	for start := i; i < len(p); i++ {
		switch {
		case p[i] == '\\':
			i++
		case p[i] == '[' && i+1 < len(p) && p[i+1] == ':':
			if end := strings.Index(p[i:min(len(p), i+20)], ":]"); end > 0 {
				i += end + 1
			}
		case p[i] == ']' && i > start:
			return i + 1
		}
	}
	return 1
}

// A search engine is looked for in the text of a pattern, made plain: go+gle,
// g(oo)gle and [fg]oogle name Google. More twisted spellings are beyond it.
// The pattern is not run: a few bytes of it could take minutes.
var (
	// A dot stands for any character, a comma for a dot.
	searchEngine = regexp.MustCompile(`g[o.]+[g.]le|[g.]o[o.]?gle|\bbing|ya+h+o+|yande[x.]|ba+i+d+u|du+c+k+d+u+c+k|` +
		`\bmsn|\baol\b|ecosia|qwant|slurp|altavista|lycos|\bask[,.]com|\blive[,.]com`)

	// codeEscape is a character by its code: \x67, \x{67}, \147, \o{147}.
	codeEscape  = regexp.MustCompile(`\\(?:x([0-9a-f]{2})|x\{([0-9a-f]{1,8})\}|(0[0-7]{0,2}|[1-3][0-7]{2})|o\{([0-7]{1,8})\})`)
	charClass   = regexp.MustCompile(`\[(?:\[:\w+:\]|[^\]])+\]`)
	emptyEscape = regexp.MustCompile(`\\[abegqz]`) // the lower case of \B, \K… too
	otherEscape = regexp.MustCompile(`\\[a-z]`)
	groupStart  = regexp.MustCompile(`\(\?(?:p?<\w+>|<?=|[:>|]|[a-z^-]+[:)])`)
	quantifier  = regexp.MustCompile(`\{\d*,?\d*\}|[()*+?]`)
	// unreadable is what could spell a name in another way.
	unreadable = regexp.MustCompile(`(?i)\\[pxrgknc1-9]|\(\?(?:[(&r\d]|[a-wyz]*x)|\(\*`)

	lookaround  = regexp.MustCompile(`^\(\?<?[!=]`)
	negativeOne = regexp.MustCompile(`^\(\?<?!`)
)

// namesEngine reports whether a pattern names a search engine.
func namesEngine(pattern string) bool {
	p := decodeEscapes(strings.ToLower(pattern))
	p = emptyEscape.ReplaceAllString(p, "")
	p = strings.ReplaceAll(p, `\.`, ",")
	p = otherEscape.ReplaceAllString(p, " ")
	p = unescape.ReplaceAllString(p, "$1")
	p = charClass.ReplaceAllStringFunc(p, func(class string) string {
		if c := class[1:2]; c != "^" && strings.Trim(class, "[]"+c) == "" {
			return strings.Replace(c, ".", ",", 1) // [Gg], in lower case
		}
		return "."
	})
	p = groupStart.ReplaceAllString(p, "")
	return searchEngine.MatchString(quantifier.ReplaceAllString(p, ""))
}

func decodeEscapes(p string) string {
	return codeEscape.ReplaceAllStringFunc(p, func(e string) string {
		m := codeEscape.FindStringSubmatch(e)
		digits, base := m[1]+m[2], 16
		if digits == "" {
			digits, base = m[3]+m[4], 8
		}
		code, err := strconv.ParseUint(digits, base, 32)
		if err != nil || code <= ' ' || code > '~' {
			return " "
		}
		return strings.ToLower(string(rune(code)))
	})
}

var (
	// visitorVar is a variable, or a function, with where a visitor comes
	// from or their browser.
	visitorVar = regexp.MustCompile(`(?i)\b(?:HTTP_)?REFERER\b|\b(?:HTTP_)?USER[-_]AGENT\b`)
	// fileTest is an <If> only about the name of the file.
	fileTest  = regexp.MustCompile(`(?i)^%\{(?:REQUEST_FILENAME|SCRIPT_FILENAME)\}\s*=~\s*m?[/#]([^/#]*)[/#]i?$`)
	exprSplit = regexp.MustCompile(`&&|\|\|`)
	unescape  = regexp.MustCompile(`\\(.)`)
	orFlag    = regexp.MustCompile(`(?i)\b(?:or|ornext)\b`)
)

// condVisitors tells which visitors a RewriteCond lets through.
func condVisitors(test, pattern string) int {
	if strings.EqualFold(test, "expr") {
		is, _ := exprVisitors(pattern)
		return is
	}
	if !visitorVar.MatchString(test) {
		return anyVisitor
	}
	pattern, negated := strings.CutPrefix(pattern, "!")
	if strings.HasPrefix(pattern, "<") || strings.HasPrefix(pattern, ">") {
		return unclearVisitor // a comparison in alphabetical order
	}
	wanted, refused := cutGroups(strings.TrimPrefix(pattern, "="), negativeOne)
	if negated {
		wanted = strings.Replace(refused, "!", "", 1) // not everything except a search engine
	}
	switch {
	case namesEngine(wanted):
		return searchVisitor
	case !negated && unreadable.MatchString(decodeEscapes(wanted)):
		return unclearVisitor
	}
	return anyVisitor
}

// exprVisitors does the same for an Apache expression, such as
// %{HTTP_REFERER} =~ /google/, and for all the other visitors (<Else>).
func exprVisitors(expr string) (is, otherwise int) {
	names := func(s string) bool {
		wanted, _ := cutGroups(s, negativeOne)
		return namesEngine(wanted)
	}
	if !visitorVar.MatchString(expr) || !names(expr) {
		return anyVisitor, anyVisitor
	}
	// A negation in front of a parenthesis concerns every part.
	expr = strings.Trim(expr, htaccessSpace)
	flip := 0
	if rest, ok := strings.CutPrefix(expr, "!"); ok && strings.HasPrefix(strings.TrimLeft(rest, htaccessSpace), "(") {
		flip, expr = 1, rest
	}
	understood := false
	for _, part := range exprSplit.Split(expr, -1) {
		if !visitorVar.MatchString(part) || !names(part) {
			continue
		}
		understood = true
		if (strings.Count(part, "!")+flip)%2 == 0 {
			is = searchVisitor
		} else if !strings.Contains(expr, "&&") {
			otherwise = searchVisitor
		}
	}
	if !understood {
		// The name and the variable are in different parts, or the split was
		// inside a regular expression.
		return unclearVisitor, anyVisitor
	}
	return is, otherwise
}

// ruleFlags reads the flags of a RewriteRule. elsewhere: it is not a
// redirect but a proxy (prerender services), a refusal, an error status.
// handlers are the handlers and types it sets.
func ruleFlags(flags string) (elsewhere bool, handlers []string) {
	for _, f := range strings.Split(strings.Trim(flags, "[]"+htaccessSpace), ",") {
		k, v, _ := strings.Cut(strings.Trim(f, htaccessSpace), "=")
		switch strings.ToLower(k) {
		case "p", "proxy", "f", "forbidden", "g", "gone":
			elsewhere = true
		case "r", "redirect":
			if code, err := strconv.Atoi(v); err == nil && (code < 300 || code > 399) {
				elsewhere = true
			}
		case "h", "handler", "t", "type":
			handlers = append(handlers, v)
		}
	}
	return elsewhere, handlers
}

const requestHost = `%\{(?:HTTP_HOST|SERVER_NAME|HTTP:Host|HTTP:X-Forwarded-Host)\}`

var (
	// Without the { in the class, a line of %{%{… would take forever.
	variable    = regexp.MustCompile(`%\{[^{}]*\}|[%$]\d`)
	literalTest = regexp.MustCompile(`[A-Za-z]{2}`)
	portSuffix  = regexp.MustCompile(`:(\d+|%\{SERVER_PORT\})$`)
	// ownServer is the host of the request, with a subdomain at most, or the
	// address of the visitor. The path may follow without a slash.
	ownServer = regexp.MustCompile(`(?i)^(?:(?:[\w-]+\.)*(?:` + requestHost + `|%\{SERVER_ADDR\})|%\{REMOTE_(?:ADDR|HOST)\})(?::\d+|:%\{SERVER_PORT\})?(?:%\{REQUEST_URI\}|\$\d)*$`)
	// hostMatch is a host taken from a condition (%1).
	hostMatch = regexp.MustCompile(`(?i)^(?:www\.|m\.|mobile\.)?%\d(?:%\{REQUEST_URI\}|\$\d)*$`)
	// hostTest is a condition on the host of the request, possibly with its
	// path, and wholeHost a pattern that captures all of it, except for www.
	hostTest  = regexp.MustCompile(`(?i)^` + requestHost + `(?:[^\w%$]|%\{(?:HTTPS|REQUEST_SCHEME|SERVER_PORT|REQUEST_URI)\})*$`)
	wholeHost = regexp.MustCompile(`(?i)^\^?(?:www\\?\.|\((?:\?:)?www\\?\.\)\??)?\((?:\.[+*]|[\w\\.-]+\\\.\w+)\)\$?$`)
)

// externalHost returns the host of a redirect, "" when it stays on the host
// of the request. What cannot be told, because it comes from a variable, is
// returned as it is written.
func externalHost(target string, conds rewriteConds) string {
	scheme, rest, absolute := strings.Cut(target, "://")
	if !absolute {
		t := strings.ToLower(target)
		fromFile := strings.HasPrefix(t, "%{env:") || // the whole address in a variable
			conds.literal && len(t) > 1 && t[0] == '%' && t[1] >= '0' && t[1] <= '9' ||
			(strings.HasPrefix(t, "http") || strings.HasPrefix(t, "ftp")) && strings.Contains(t, ":") && variable.MatchString(t)
		if fromFile {
			return target
		}
		return ""
	}
	// A path, with an address in its query string.
	if strings.ContainsAny(variable.ReplaceAllString(scheme, ""), "/?#") {
		return ""
	}
	// Browsers ignore more slashes.
	host := strings.TrimLeft(rest, "/")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	host = host[strings.LastIndexByte(host, '@')+1:]
	if host == "" || ownServer.MatchString(host) ||
		hostMatch.MatchString(host) && conds.hostCapture && !conds.or {
		return ""
	}
	if host = portSuffix.ReplaceAllString(host, ""); isLoopback(host) {
		return ""
	}
	return host
}

// isLoopback recognises the address of the visitor's own computer, where
// some rules send the crawlers they block.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// shown makes a value written by an attacker safe to print: short, without
// control characters nor those that change the direction of the text.
func shown(s string) string { return shownN(s, maxShown) }

func shownN(s string, n int) string {
	return truncate(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?")), n)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
