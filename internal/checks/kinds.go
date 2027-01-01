package checks

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/encodia/wpatrol/internal/findings"
)

// kind is a kind of problem: what the findings about it have in common.
// Checks write the full message, a kind gives the short texts.
//
// Fixes never ask to delete what shows how an attacker got in before saving
// a copy of it.
type kind struct {
	// key starts the Key of the findings (see findings.Finding).
	key string
	// title is what to do or what is wrong, in a few words: no paths, no
	// addresses. With a %s it is completed by about or named.
	title string
	// reason is why it matters, in a sentence; fix is what to do.
	reason, fix string
	// command fixes the problem as it is ("" = no such command).
	command string
}

// noKind is for the base of other findings.
var noKind = kind{}

// of completes a finding with the key and the texts of its kind.
func (k kind) of(f findings.Finding) findings.Finding {
	f.Key = k.key
	f.Title, f.Reason, f.Fix, f.Command = k.title, k.reason, k.fix, k.command
	return f
}

// plus adds to the key what tells the problem from others of its kind.
func (k kind) plus(key string) kind {
	k.key = strings.TrimSpace(k.key + " " + key)
	return k
}

// about completes the title. The values may come from the site.
func (k kind) about(values ...string) kind {
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = inTitle(v)
	}
	k.title = fmt.Sprintf(k.title, args...)
	return k
}

// named completes the title with the name of a file.
func (k kind) named(path string) kind { return k.about(filepath.Base(path)) }

func (k kind) because(reason string) kind { k.reason = reason; return k }
func (k kind) fixedBy(fix string) kind    { k.fix = fix; return k }

// run sets the command that fixes the problem of a file.
func (k kind) run(command, path string) kind {
	k.command = ""
	if q := shellQuote(path); q != "" {
		k.command = command + " " + q
	}
	return k
}

// inTitle makes a value written by others fit for a title: short, on one
// line, and not an address, which chat services would turn into a link.
func inTitle(s string) string {
	return shownN(strings.ReplaceAll(strings.TrimSpace(s), "://", ":"), 60)
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./][A-Za-z0-9_@%+=:,./-]*$`)

// shellQuote writes a value as one word of a shell command. File names can
// be chosen by an attacker and commands are copied into a root shell: it
// returns "" when the value cannot be shown as it is.
func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	if s == "" || strings.HasPrefix(s, "-") || strings.ToValidUTF8(s, "") != s ||
		strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return ""
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sentence starts a sentence with s.
func sentence(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(unicode.ToUpper(r[0])) + string(r[1:])
}

// approveFix is the fix of a change that may be legitimate.
func approveFix(siteName, otherwise string) string {
	fix := "If you know this change, approve it"
	if q := shellQuote(siteName); q != "" {
		fix += " with: wpatrol approve " + q
	}
	return fix + ". Otherwise " + otherwise
}

const (
	saveThenRemove  = "Save a copy of the file, then remove it and look for how it got there."
	saveThenRestore = "Save a copy of the file, then restore the original and look for how it was changed."
	treatAsAttack   = "treat the site as compromised: save a copy, then look for how it happened."
)

// Core.
var (
	coreModified   = kind{key: "modified", title: "Restore the core file %s", reason: "It is not the one of the official release: it may contain malware.", fix: "Save a copy of the file, then reinstall the same version of WordPress from the dashboard."}
	coreSampleBad  = kind{key: "modified", title: "Check wp-config-sample.php: suspicious code", reason: "It was changed and contains code typical of malware.", fix: saveThenRestore}
	coreSample     = kind{key: "modified", title: "wp-config-sample.php was edited", reason: "WordPress never loads it, but it may hold a copy of real settings.", fix: "Delete it if nobody needs it."}
	coreCutNames   = kind{key: "cut names", title: "Reinstall the core: files with cut names", reason: "Some core files are missing because their names were cut when WordPress was extracted."}
	coreMissing    = kind{key: "missing", title: "Restore the missing core file %s", reason: "A file of WordPress is missing: something in the site may not work.", fix: "Reinstall the same version of WordPress from the dashboard."}
	coreMissingAll = kind{key: "more missing", title: "Reinstall the core: many files are missing", reason: "More files of WordPress are missing than the ones listed.", fix: "Reinstall the same version of WordPress from the dashboard."}
	coreCopies     = kind{key: "truncated copies", title: "Delete truncated copies of core files", reason: "They were left by an incomplete extraction of WordPress.", fix: "They are safe to delete."}
	coreMalware    = kind{key: "malware name", title: "Check %s: a name used by malware", reason: "Known malware uses this file name, and WordPress does not.", fix: saveThenRemove}
	coreExtraPHP   = kind{key: "extra php", title: "Check %s: not part of WordPress", reason: "PHP files among those of WordPress are a common place for backdoors.", fix: "If nobody knows it, save a copy of the file, then remove it and look for how it got there."}
	corePHPINI     = kind{key: "php settings", title: "Check %s in a core directory", reason: "It can run a hidden file on every request.", fix: saveThenRemove}
	coreBackup     = kind{key: "backup copy", title: "Delete the old copy %s", reason: "It is a copy of a core file left by a manual edit.", fix: "Delete it if it is not needed."}
	coreExtra      = kind{key: "extra file", title: "Check %s: not part of WordPress", reason: "It was found in a directory that should only hold the files of WordPress.", fix: "Delete it if nobody needs it."}
	coreDeployment = kind{key: "deployment tool", title: "Move %s out of the web root", reason: "Deployment files are harmless here, but visitors do not need them.", fix: "Keep it out of the web root."}
	coreHtList     = kind{key: "htaccess allow-list", title: "Malware left .htaccess files in the core", reason: "They let only a list of PHP files run: known malware does it to protect its own.", fix: "Save a copy of them, check the files they allow, then reinstall WordPress and look for how they got there."}
	coreHtPattern  = kind{key: "htaccess pattern", title: "Check the .htaccess files in the core", reason: "Malware writes them in many directories to block every file except its own.", fix: "Save a copy of them, then remove the ones nobody knows."}
	coreHtaccess   = kind{key: "htaccess", title: "An .htaccess file in a core directory", reason: "It is often added as hardening, but WordPress does not ship it.", fix: "Check that you know its content."}
	coreListings   = kind{key: "listing files", title: "Delete the .listing files in the core", reason: "They were left by a copy of the site over FTP.", fix: "They are safe to delete."}
)

// Uploads, themes and plugins.
var (
	uploadsPHP      = kind{key: "php file", title: "Check the PHP file %s in uploads", reason: "Uploads should hold no code: this is where attackers leave backdoors.", fix: "If no plugin needs it, save a copy of the file, then remove it and look for how it got there."}
	uploadsKnownBad = kind{key: "php file", title: "Check %s in uploads: suspicious code", reason: "A plugin keeps custom code in it, but this code is typical of malware.", fix: "Save a copy of the file, then remove the code nobody wrote."}
	uploadsKnown    = kind{key: "php file", title: "Custom code in %s, in uploads", reason: "A plugin keeps custom code in it by design.", fix: "Review it now and then."}
	uploadsINI      = kind{key: "php settings", title: "Check %s in uploads", reason: "It can run a hidden file on every request.", fix: saveThenRemove}
	uploadsHidden   = kind{key: "hidden extension", title: "Check %s: a hidden PHP extension", reason: "Some servers run it as PHP, whatever its last extension.", fix: "If nobody knows it, save a copy of the file, then remove it."}
	uploadsDisguise = kind{key: "hidden php", title: "Check %s: PHP code in disguise", reason: "It contains PHP but its name says otherwise: malware hides this way.", fix: saveThenRemove}
	htaccessKind    = kind{key: "htaccess", title: "Check an .htaccess file: dangerous directives", fix: "Save a copy of the file, then remove the directives nobody knows."}
	htaccessList    = kind{key: "htaccess allow-list", title: "Malware left an .htaccess file", reason: "It lets only a list of PHP files run: known malware does it to protect its own.", fix: "Save a copy of it, check the files it allows, then remove it and look for how it got there."}
	malwareFile     = kind{key: "signature", title: "Malware in %s", fix: "Save a copy of the file, then restore the plugin or theme from its official package and look for how it got there."}
	malwareRule     = kind{key: "rule", title: "Check %s: possible malware", fix: "Read the file: if it is malware, save a copy, then restore the plugin or theme from its official package."}
	fileModified    = kind{key: "modified", title: "Restore %s: a file was changed", reason: "It is not the one of the official release: it may contain malware.", fix: "Save a copy of the file, then reinstall the same version from wordpress.org."}
	fileAdded       = kind{key: "added", title: "Check %s: a PHP file was added", reason: "It is not in the official release: it may be a backdoor.", fix: saveThenRemove}
	fileChanged     = kind{key: "changed since", title: "Check %s: a file was changed", reason: "It changed without a new version or a deploy."}
	fileNew         = kind{key: "added since", title: "Check %s: a PHP file was added", reason: "It appeared without a new version or a deploy."}
)

// Administrators and database.
var (
	adminsFirst    = kind{key: "first check", title: "Review the administrators", reason: "They are the reference for the next scans: forgotten accounts are found here.", fix: "Remove the ones nobody knows or needs."}
	adminsTwoFA    = kind{key: "two-factor", title: "Turn on two-factor authentication", reason: "Administrators without it are open to guessed or stolen passwords.", fix: "Install a two-factor plugin and turn it on for every administrator."}
	dbAddress      = kind{key: "address", title: "Check the address of the site: it changed", reason: "Changing it is the quickest way to send visitors to another site."}
	dbCode         = kind{key: "code", title: "Remove the code injected in the database", fix: "Save a copy of the content, then remove the code and look for how it got there."}
	dbPluginPath   = kind{key: "plugin outside", title: "Check a plugin loaded from elsewhere", reason: "WordPress runs a file outside the plugins directory on every request.", fix: "Save a copy of the file, then remove the entry from the active plugins."}
	dbPluginGone   = kind{key: "plugin missing", title: "Deactivate a plugin that is not there", reason: "The database lists as active a plugin whose files are gone.", fix: "Open the list of plugins in the dashboard: WordPress deactivates it."}
	cronCode       = kind{key: "cron code", title: "Remove the code injected in the cron events", fix: "Save a copy of the event, then remove it and look for how it got there."}
	cronOutside    = kind{key: "cron outside", title: "Check the scheduled event %s", reason: "Code outside plugins and themes handles it: a way to reinstall malware after a cleanup.", fix: "If nobody knows the code, save a copy of it, then remove the code and the event."}
	cronNew        = kind{key: "cron new", title: "Check the new scheduled event %s", reason: "It runs code that loads before plugins, and was not there before."}
	growthUsers    = kind{key: "growth", title: "Check the newest users: unusual growth", reason: "Mass registrations are usually spam bots.", fix: "Delete the fake ones, and turn off open registration if the site does not need it."}
	growthPosts    = kind{key: "growth", title: "Check the newest posts: unusual growth", reason: "SEO spam creates posts by the thousand.", fix: "Check the newest posts and pages."}
	growthOptions  = kind{key: "growth", title: "Check the newest options: unusual growth", reason: "Malware and faulty plugins store data in options.", fix: "Check the options with the highest option_id."}
	growthTable    = kind{key: "growth", title: "The table %s grew unusually", reason: "It may be a log or a queue that nobody empties.", fix: "Check which plugin writes to it."}
	healthAutoload = kind{key: "autoload", title: "Reduce the autoloaded options", reason: "They are loaded on every page and slow the site down.", fix: "Set autoload to off for the ones not needed everywhere, and remove those of plugins no longer installed."}
	healthTransi   = kind{key: "transients", title: "Delete the expired transients", reason: "WordPress removes them only when they are read, and they fill the options.", fix: "Delete them with: wp transient delete --expired, and check that WP-Cron runs."}
	healthActions  = kind{key: "actions", title: "Clean the Action Scheduler queue", reason: "Old actions slow down every run of the queue.", fix: "Delete them from WooCommerce, Status, Scheduled Actions, and shorten how long they are kept."}
	healthRevs     = kind{key: "revisions", title: "Limit the revisions of posts", reason: "There are more than three for each published post or page.", fix: "Set WP_POST_REVISIONS to 10 and delete the old ones."}
	healthOrphans  = kind{key: "orphans", title: "Clean up the orphaned metadata", reason: "These rows belong to content that was deleted.", fix: "After a backup, delete them with a database cleanup plugin."}
)

// Files and settings that help an attacker.
var (
	projectDump    = kind{key: "dump", title: "Delete a forgotten database dump", reason: "It cannot be reached from the web, but it is a copy of all the data.", fix: "Delete it, or keep it off the server."}
	projectArchive = kind{key: "archive", title: "Delete a forgotten archive", reason: "It cannot be reached from the web, but it is often an old backup.", fix: "Delete it, or keep it off the server."}
	webDump        = kind{key: "dump", title: "Move a database dump out of the web root", reason: "Whoever guesses its address downloads the whole database.", fix: "Move it out of the web root or delete it. If it was downloaded, change the passwords."}
	webArchive     = kind{key: "archive", title: "Move an archive out of the web root", reason: "It is often a backup of the site, and whoever guesses its address downloads it.", fix: "Move it out of the web root, or delete it."}
	webConfigPass  = kind{key: "config copy", title: "Delete a copy of wp-config.php", reason: "The web server shows it as text, with the database password and the keys.", fix: "Delete it, then change the database password and the secret keys."}
	webConfig      = kind{key: "config copy", title: "Delete a copy of the configuration", reason: "The web server shows it as text.", fix: "Delete it, and change any password in it."}
	webEnvLibrary  = kind{key: "env", title: "An .env file of a library can be downloaded", reason: "It belongs to the tests of a library and holds no secret of the site.", fix: "Deny access to .env files in the web server."}
	webEnvSecret   = kind{key: "env", title: "Protect the .env file: it holds passwords", reason: "It can be downloaded unless the web server denies it.", fix: "Move it out of the web root or deny access to it, then change the passwords and keys in it."}
	webEnv         = kind{key: "env", title: "Protect the .env file", reason: "It can be downloaded unless the web server denies it.", fix: "Move it out of the web root, or deny access to it."}
	webBackups     = kind{key: "backups", title: "Protect the backups in the web root", reason: "Only an .htaccess file protects them, and nginx ignores it.", fix: "Deny access to the directory in the web server, or keep backups off the server."}

	configAll     = kind{key: "read by everyone", title: "Restrict access to %s", reason: "Every user of the server can read the database password.", fix: "Set the permissions to 640, or 600 if the web server reads it as the same user."}
	configGroup   = kind{key: "read by group", title: "Restrict access to %s", reason: "The sites of other users can read the database password.", fix: "Set the permissions to 600 if PHP runs as the owner of the file, otherwise give each site its own group."}
	openDirectory = kind{key: "writable directory", title: "Restrict access to the directory %s", reason: "Every user of the server can add PHP files to the site.", fix: "Set the permissions to 755."}
	openPHP       = kind{key: "writable php", title: "Restrict access to %s", reason: "Every user of the server can change the code of the site.", fix: "Set the permissions to 644."}
	openFile      = kind{key: "writable file", title: "Restrict access to %s", reason: "Every user of the server can change it.", fix: "Set the permissions to 644."}
	sharedUser    = kind{key: "shared user", title: "Give the site its own system user", reason: "Sites with the same user are not isolated: a compromise of one exposes the others.", fix: "Use a user for each site if they belong to different customers or purposes."}

	debugShown    = kind{key: "WP_DEBUG", title: "Stop showing errors to visitors", reason: "They reveal paths and details of the site.", fix: "Set WP_DEBUG, or WP_DEBUG_DISPLAY, to false."}
	fileEditor    = kind{key: "DISALLOW_FILE_EDIT", title: "Turn off the theme and plugin editor", reason: "Whoever gets an administrator account can write PHP code with it.", fix: "Add define('DISALLOW_FILE_EDIT', true) to the configuration."}
	exampleKeys   = kind{key: "example keys", title: "Replace the example secret keys", reason: "Login cookies can be forged.", fix: "Generate new keys at https://api.wordpress.org/secret-key/1.1/salt/"}
	sharedKeys    = kind{key: "shared keys", title: "Give the site its own secret keys", reason: "It has the same keys as another site: a copied configuration.", fix: "Generate new keys at https://api.wordpress.org/secret-key/1.1/salt/"}
	debugLog      = kind{key: "debug log", title: "Delete the public debug log", reason: "It can be downloaded, and holds paths, queries and sometimes personal data.", fix: "Delete it, and set WP_DEBUG_LOG to a path outside the web root."}
	repoDirectory = kind{key: "repository", title: "Protect the %s directory", reason: "The code and its history can be downloaded unless the web server denies it.", fix: "Deploy without it, or deny access to it."}
	iniInclude    = kind{key: "allow_url_include", title: "Turn off allow_url_include", reason: "PHP can include code from remote addresses, which makes many vulnerabilities worse.", fix: "Remove the setting."}
	iniErrors     = kind{key: "display_errors", title: "Stop showing errors to visitors", reason: "They reveal paths and details of the site.", fix: "Set display_errors to off."}
	iniPrepend    = kind{title: "Check %s: a file runs on every request", reason: "It is a known way to keep malware running.", fix: "If nobody knows the file, save a copy of it, then remove the setting."}
	httpPHP       = kind{key: "php in uploads", title: "Deny PHP in the uploads directory", reason: "A PHP file uploaded there would run.", fix: "Deny PHP in uploads, and pass to PHP only files that exist."}
	httpListing   = kind{key: "directory listing", title: "Turn off the directory listing", reason: "Everyone can see the list of the uploaded files, private ones included.", fix: "Turn off autoindex (nginx) or Options Indexes (Apache)."}
	httpXMLRPC    = kind{key: "xml-rpc", title: "Turn off XML-RPC if nobody uses it", reason: "It allows trying many passwords in one request.", fix: "Turn it off, unless Jetpack or the WordPress apps need it."}
	httpUsers     = kind{key: "user names", title: "Hide the names of the users", reason: "Everyone can list them, and they are often the logins.", fix: "Block the enumeration, or use strong passwords and two-factor authentication."}
	pluginClosed  = kind{key: "closed", title: "Replace %s: closed on wordpress.org", reason: "It gets no more updates, not even for security.", fix: "Remove or replace it."}
	pluginOld     = kind{key: "abandoned", title: "Consider replacing %s: abandoned", reason: "Its author has not updated it for two years: it does not get security fixes.", fix: "Look for an alternative that is maintained."}
	coreInsecure  = kind{key: "core security", title: "Update WordPress: security fixes missing", reason: "The vulnerabilities fixed in the newer release are public."}
	coreBranch    = kind{key: "core branch", title: "Update WordPress to a newer branch", reason: "This branch gets only security fixes.", fix: "Plan the update to the latest version."}
	phpEnded      = kind{key: "php", title: "Move the site from PHP %s", reason: "This version no longer receives security fixes.", fix: "Move the site to a supported version of PHP."}
	phpEnding     = kind{key: "php", title: "Plan the move from PHP %s", reason: "This version stops receiving security fixes soon.", fix: "Plan the move to a newer version of PHP."}
	updatesReady  = kind{key: "updates", title: "Install the updates of plugins and themes", reason: "Updates often contain security fixes.", fix: "Install them from the dashboard, after a backup."}
)

// moreKind is for the finding that only counts what has no room. When these
// are signs of a compromise the count is part of the key: one more infected
// file must not go unnoticed because there are many already.
func moreKind(check, key, title string, n int) kind {
	if checkCategory[check] == findings.Compromise {
		key = fmt.Sprintf("%d %s", n, key)
	}
	return kind{key: key, title: title, reason: "Only the first ones are listed.",
		fix: "Start from the ones listed: the next scans list the others."}
}
