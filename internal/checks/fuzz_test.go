package checks

import "testing"

// The files of a compromised site are written by the attacker: the
// signatures and the PHP readers must never crash or hang a scan.

func FuzzSignatures(f *testing.F) {
	for _, s := range []string{
		wpvcd, ndsw, balada, skimmerJS, legitScript + obfuscatedTail,
		"<?php @eval(base64_decode('ZWNobyAxOw=='));",
		`<?php if (stripos($_SERVER['HTTP_USER_AGENT'], 'googlebot') !== false) { echo file_get_contents('http://example.invalid/'); }`,
		`<div style="display:none"><a href="https://example.invalid/">cialis</a></div>`,
		"", "<?php", "eval(", "_0x",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		matchPHPFile(data)
		matchJSFile(data)
		matchSignature(data)
	})
}

func FuzzPHPContent(f *testing.F) {
	for _, s := range []string{
		"<?php exit(0); ?>\n{\"a\":1}",
		"<?php /* */ system('id'); exit; ?>",
		"<?php $a = array('x' => 'y', 1 => 2);",
		"<?php // Silence is golden.",
		"<?php $s = \"//not a comment\"; eval($_POST['c']);",
		"<?php echo '<<<EOT' ?>", "<?php '", "<?php /*", "<?php \"\\",
		"<FilesMatch \".*\">\nOrder Allow,Deny\nDeny from all\n</FilesMatch>\n<FilesMatch \"^(index.php|gbb.php)$\">\nAllow from all\n</FilesMatch>",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		stripComments(data)
		stripStrings(data)
		isDataOnly(data)
		containsDangerous(data)
		startsWithExit(data)
		malwareAllowList(data)
	})
}

func FuzzHtaccess(f *testing.F) {
	for _, s := range []string{
		lockHtaccess, wordfenceHtaccess, googleRedirect,
		"php_value auto_prepend_file \\\n\"/tmp/x.php\"",
		"<FilesMatch \"\\.(ico|php)$\">\nSetHandler application/x-httpd-php\n</FilesMatch>",
		"<If \"%{HTTP_REFERER} =~ /google/ && -f '/x'\">\nRedirect / http://evil.example/\n</If>",
		"RewriteCond %{HTTP_REFERER} ^(?!x(y)\\)) [NC", "AddHandler php-script .ico .", "<", "</", "\\", "RewriteRule \"",
	} {
		f.Add([]byte(s))
	}
	r := reviewerFor("example.com")
	f.Fuzz(func(t *testing.T, data []byte) {
		r.threats(data)
	})
}
