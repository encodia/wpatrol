# wpatrol

[![CI](https://github.com/encodia/wpatrol/actions/workflows/ci.yml/badge.svg)](https://github.com/encodia/wpatrol/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/encodia/wpatrol)](https://github.com/encodia/wpatrol/releases/latest)
[![License](https://img.shields.io/github/license/encodia/wpatrol)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/encodia/wpatrol/badge)](https://scorecard.dev/viewer/?uri=github.com/encodia/wpatrol)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17246/badge)](https://www.bestpractices.dev/projects/17246)

**English** · [Italiano](README.it.md)

**A security patrol for every WordPress site on your server.** One static binary finds every WordPress installation on a Linux server and checks them every day from the outside, for malware, modified files, new administrators and anything an attacker could download. When something new turns up, you get an alert by email, Discord, Slack or Telegram.

<p align="center">
  <img src="docs/images/scan.svg" alt="wpatrol scan output: a compromised site with a modified core file, PHP hidden in uploads and a new administrator; another site with a downloadable copy of wp-config.php, a database dump and a .git directory in the web root" width="880">
</p>

> **Status:** in active development, before version 1.0. Configuration and output may still change between versions: the notes of each release say so.

## Why wpatrol

- **It watches from outside the site.** Security plugins run inside WordPress, so a compromised site can switch them off or fool them. wpatrol never runs the code of the sites: it reads their files as text and their database read-only (see [Principles](#principles)).
- **Every site on the server, nothing to set up per site.** Classic installations, Bedrock, Radicle and RunCloud apps are found by themselves, and a new site is checked from the next scan.
- **It tells you what is new.** Every problem is notified once, the alert says when it is resolved, a weekly summary per server confirms that wpatrol is still running, and a [heartbeat](#heartbeat-dead-mans-switch) lets Uptime Kuma, healthchecks.io and similar monitors raise an alert when it stops.
- **Few false positives.** Precise signatures of known malware instead of generic patterns: on 15 of the most popular plugins (about 24,000 PHP files) it reports nothing. [Levels](#levels), as in PHPStan, choose how much to see.
- **Made to fit in.** JSON output, exit codes for scripts, and events for Wazuh and other SIEMs.
- **Releases you can verify.** Signed with minisign, with build provenance and an SBOM; `self-update` refuses any release not signed with the wpatrol key.

## What it finds

| | |
|---|---|
| **Compromise** | Core, plugin and theme files that differ from the official wordpress.org releases · known PHP and JavaScript malware (web shells, WP-VCD, Balada Injector, card skimmers, SEO spam) · PHP hidden in `uploads` · new or promoted administrators · changed site address · code injected in the database · suspicious cron events |
| **Exposure** | Known vulnerabilities of core, plugins and themes (Wordfence Intelligence, free API key) · downloadable copies of `wp-config.php`, `.env` files, database dumps and backups · `.git` in the web root · configuration readable by other users of the server · errors shown to visitors |
| **Hygiene** | WordPress without its security fixes · closed or abandoned plugins · PHP out of support · administrators without two-factor authentication · theme and plugin editor on |
| **Maintenance** | Database health: unusual growth, heavy autoloaded options, expired transients, full queues |

The full list, with severities, is under [Checks](#checks).

## Quick start

```sh
# 1. Install: verifies the release and schedules a daily scan
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --timezone Europe/Rome

# 2. Add a Discord or Slack webhook, a Telegram bot or an email account to /etc/wpatrol/config.yaml, then try it
sudo wpatrol notify test

# 3. First scan
sudo wpatrol scan
```

From then on the daily scan sends alerts by itself. Options, installing without `sudo`, updating and uninstalling are under [Installation](#installation).

**Contents:** [Principles](#principles) · [Installation](#installation) · [Usage](#usage) · [Levels](#levels) · [Checks](#checks) · [Configuration](#configuration) · [Notifications](#notifications) · [How installations are found](#how-installations-are-found) · [Development](#development) · [Contributing](#contributing) · [Privacy](#privacy) · [License](#license-and-legal-notes)

## Principles

- **It never runs the code of the sites.** wpatrol does not load WordPress, does not use WP-CLI and does not execute `wp-config.php`: it reads files as text. A compromised site must not be able to influence the check.
- **It only reads the database.** To check the administrators it connects to the database of the site with the credentials of its configuration, in a read-only session: it runs only `SELECT`, and the server refuses any write anyway.
- **It says what it could not check.** Unreadable paths, configurations not found and checks that could not run are always reported, never skipped silently.
- **One static binary.** Nothing to install on the server: it runs on the main Linux distributions, on amd64 and arm64.

## Installation

```sh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --timezone Europe/Rome
```

The installer:
1. downloads the binary for the architecture of the server (amd64 or arm64) from the public releases;
2. verifies it with the published SHA-256 checksums, and with the minisign signature too when the `minisign` command is installed on the server;
3. installs it as `/usr/local/bin/wpatrol`;
4. creates `/etc/wpatrol/config.yaml` (mode 600) if it does not exist;
5. installs the daily scan.

Options (after `sh -s --`):

| Option | Meaning |
|---|---|
| `--times 05:00,14:00` | Times of the daily scan (default 05:00 and 14:00) |
| `--timezone Europe/Rome` | Time zone of the times; without it, the server's |
| `--version v0.2.0` | Install a specific version |
| `--no-schedule` | Do not install the daily scan |
| `--uninstall` | Remove wpatrol and its schedule, keeping configuration and state (see [Uninstalling](#uninstalling)) |
| `--uninstall --purge` | Also remove configuration and state (`/etc/wpatrol` and `/var/lib/wpatrol`) |

After installing: add the notification channels to `/etc/wpatrol/config.yaml`, then run `wpatrol notify test` and `wpatrol scan`.

### Without sudo

On servers where you cannot use `sudo`, run the same command without `sudo`:

```sh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sh -s -- --timezone Europe/Rome
```

wpatrol installs for your user and, when it does not run as root, uses these paths by itself (no `--config` needed):

| | as root | as a user |
|---|---|---|
| Program | `/usr/local/bin/wpatrol` | `~/.local/bin/wpatrol` |
| Configuration | `/etc/wpatrol/config.yaml` | `~/.config/wpatrol/config.yaml` |
| State and caches | `/var/lib/wpatrol` | `~/.local/state/wpatrol` |
| Directories searched for sites | `/home`, `/var/www`, `/srv` | your home |
| Daily scan | systemd timer | your crontab |

Options, updates (`wpatrol self-update`) and commands are the same. If `~/.local/bin` is not in the `PATH`, the installer shows the line to add to your shell profile. Differences to keep in mind:
- **only the files your user can read are checked**. Directories of other users, if you list them in `discovery.roots`, show up as "not scanned (permission denied)";
- there are no systemd limits on CPU and memory. The scan still runs with the lowest CPU priority (`nice`) and, where `ionice` exists, the lowest disk priority;
- the output of the last scheduled scan is in `~/.local/state/wpatrol/last-scan.txt`, overwritten at every run. `wpatrol schedule status` shows the crontab lines and the time of the last run.

### Updating

```sh
sudo wpatrol self-update            # install the latest version, if newer
sudo wpatrol self-update --check    # only tell whether an update exists (exit code 1 if so)
sudo wpatrol self-update --rollback # go back to the previous version
sudo wpatrol self-update --version v0.2.0
```

Every update verifies the **minisign signature** of `checksums.txt` with the public key built into the binary, then the checksum of the binary. A release not signed with the wpatrol key is refused, even if someone managed to publish it in the right place. The replacement is atomic, and the previous version stays in `/usr/local/bin/wpatrol.prev`.

#### Upgrading from an earlier version

New settings always have a default, so an existing configuration keeps working without changes. What changes, and what you may want to set:

| From | To | What to do |
|---|---|---|
| before 0.16.0 | 0.16.0 or later | Run `sudo wpatrol schedule install` once: the scan service can then write to `/var/log/wpatrol`, where reports are saved (and where the suggested events file is). Until then scheduled scans still run, but they cannot save reports and print `report: … read-only file system` in the journal. |
| before 0.16.0 | 0.16.0 or later | **Reports of the scans are saved and kept for 90 days** (see [Full results of the scans](#full-results-of-the-scans)). To keep them for another period, or not at all, add `reports.max_age` to the configuration (below). |

```yaml
reports:
  max_age: 365d    # default 90d; also 30d, 720h…; 0 saves no reports
```

`wpatrol config check` shows the settings in use, defaults included: the `reports:` line says where reports are kept, for how long, and whether that is the default.

Automatic updates replace only the binary: what is done by `schedule install` has to be run by hand, once per server.

#### Automatic updates

A daily job can install new releases by itself. It is off by default; it is turned on in the configuration.

**Turning them on**, once per server (without root, run the same commands without `sudo`; the configuration is then `~/.config/wpatrol/config.yaml`):

1. Update by hand to a version that has automatic updates (v0.13.0 or later):
   ```sh
   sudo wpatrol self-update
   ```
2. Install the daily update job. The times of the scans already installed are kept:
   ```sh
   sudo wpatrol schedule install
   ```
3. Add to `/etc/wpatrol/config.yaml`:
   ```yaml
   update:
     auto: patch   # off (default), patch, minor or all
     delay: 2d     # only releases published at least this long ago (0, 12h, 2d…)
   ```
4. Check:
   ```sh
   sudo wpatrol config check
   ```
   It must show `auto update: patch, releases published at least 2d ago`, without warnings.

Keep this order: a version without automatic updates refuses a configuration with `update`, so its scans would fail until it is updated.

| `auto` | Installs by itself | Example |
|---|---|---|
| `off` | nothing (default) | |
| `patch` | fixes of the installed version | 0.13.0 → 0.13.1 |
| `minor` | new versions with the same first number; before 1.0 these may change the configuration or the behavior | 0.13 → 0.14, 1.2 → 1.3 |
| `all` | every new version, major ones included | 1.4 → 2.0 |

`patch` is the safe choice. Versions that `auto` does not cover are announced by the scans as available, saying that they must be installed by hand: read their notes, then `sudo wpatrol self-update`.

**How it works**
- **When.** The job runs once a day, between 03:00 and 04:59 server time, at a minute of its own for every server (`wpatrol schedule install` shows it; `systemctl list-timers wpatrol-update.timer` shows the next run). A release is installed at the first run after it has been published for `delay`: with `0`, within a day.
- **What it checks.** The usual signature and checksum, then the new binary is tried on this server: it must start and accept the configuration (`config check`). If it does not, nothing is replaced and the failure is notified.
- **What it notifies.** Every update ("updated from 0.13.0 to 0.13.1", with the command to go back) and every failure, once per release, on the channels of `notify`.
- **Going back.** `sudo wpatrol self-update --rollback` restores the version replaced by the last update.
- **Log.** `journalctl -u wpatrol-update` with systemd. `sudo wpatrol self-update --auto` runs the job now and says what it would do or did.
- **Why a job of its own.** The scan cannot write the binary (read-only file system), so a scan influenced by a compromised site cannot replace it; the update job can write only the directory of the binary. A release whose scans fail can still be replaced by the next one.
- `delay` gives time to notice a broken release, or a stolen signing key, before it reaches every server. Nothing happens while `auto` is `off`, so the job is always installed: turning updates on or off is a change of the configuration.
- Without root, the job is a line of your crontab and updates `~/.local/bin/wpatrol`.

**Verifying a release yourself.** Besides the minisign signature, every file of a release has a **provenance attestation**, which proves that it was built by the release workflow of this repository from the tagged commit, and every binary comes with a CycloneDX **SBOM** (`wpatrol_linux_amd64.cdx.json`) listing the modules compiled into it. The attestation is also published as a file of the release (`wpatrol.intoto.jsonl`):

```sh
gh attestation verify wpatrol_linux_amd64 --repo encodia/wpatrol
minisign -Vm checksums.txt -P RWSXejvH8y0MDLwMms3qgy74abIGkhYX48eFJ3vnpaR8aBQYEDeqMHuL
sha256sum -c --ignore-missing checksums.txt
```

### Daily scan

```sh
sudo wpatrol schedule install --times 05:00,14:00 --timezone Europe/Rome
sudo wpatrol schedule status    # next runs and result of the last one
sudo wpatrol schedule remove
journalctl -u wpatrol           # log of the scans (systemd)
sudo wpatrol report             # full results of the last scan
journalctl -u wpatrol-feed      # log of the feed updates
journalctl -u wpatrol-update    # log of the automatic updates
```

With systemd, `wpatrol.service` and `wpatrol.timer` are installed, plus `wpatrol-feed.service` and `wpatrol-feed.timer` for the hourly update of the vulnerability feed (see [Known vulnerabilities](#known-vulnerabilities)) and `wpatrol-update.service` and `wpatrol-update.timer` for the automatic updates, which do nothing unless `update.auto` is set (see [Automatic updates](#automatic-updates)). Running `wpatrol schedule install` again without `--times` and `--timezone` keeps the times already installed. The scan service runs `wpatrol scan --notify`, doing its best not to disturb the sites:
- lowest CPU and disk priority (`Nice=19`, idle I/O class), at most half a core (`CPUQuota=50%`); above 384 MB of memory the kernel reclaims the cache of the files read, and 1 GB is the hard limit;
- read-only file system except `/var/lib/wpatrol` (state) and `/var/log/wpatrol` (events, reports), plus the directories set elsewhere in the configuration for them; no privileges beyond reading files;
- if the server was off at the scheduled time, the scan starts at the next boot.

Exit code 1 (problems found) is not an error. Exit code 2 (checks that could not run, notifications not sent) marks the service as failed, visible with `systemctl --failed`.

If `journalctl -u wpatrol` shows "killed by the OOM killer", the scan reached the memory limit of the service. What fills it is mostly the kernel's cache of the files read (`anon-rss` in the kernel message, wpatrol's own memory, stays small), on servers with very many files and especially after a reboot. The service now has `MemoryHigh=384M` and `MemoryMax=1G`; a schedule installed earlier, with `MemoryMax=512M` only, gets them with `sudo wpatrol schedule install`. Or the limit can be raised on that server only, with an override that installs and updates keep:

```sh
sudo mkdir -p /etc/systemd/system/wpatrol.service.d
printf '[Service]\nMemoryMax=1536M\n' | sudo tee /etc/systemd/system/wpatrol.service.d/memory.conf
sudo systemctl daemon-reload
```

Without systemd, `/etc/cron.d/wpatrol` is written, with the output sent to syslog. As a user, without root, the lines are added to your crontab between the comments `# BEGIN wpatrol` and `# END wpatrol`; the other lines of the crontab are not touched.

**Time zones with cron.** cron does not handle time zones. If `--timezone` differs from the server's, wpatrol writes two lines for every time, one for standard time and one for daylight saving time. With the server in UTC, for example, 05:00 in Rome becomes 03:00 and 04:00. The scan started at the wrong hour exits at once without doing anything, so the scan always runs at the right time, also after the clocks change.

**How heavy a scan is.** Measured on 6 complete sites, one with 28,800 files in `uploads`, with a warm disk cache:
- first scan: 2 seconds, 750 MB read;
- next scans: 0.7 seconds, 7 MB read, 40 MB of memory.

The first scan reads the core files entirely (about 3,300 files, 100 MB per site) and the first 1024 bytes of every file in `uploads`; the next scans read only new or changed files. The *change time* of a file is set by the kernel whenever the file changes and cannot be faked with `touch`, so a modified file is always read again:
- the MD5 of every core file is kept in `core-cache/` (one file per site) and compared with the size, modification time, change time and inode of the file;
- for `uploads`, which can hold millions of files, only the start of the last complete check and the files found suspicious are kept in `uploads-state/` (a few hundred bytes per site): a file whose change time is earlier has not changed since then. Memory does not grow with the number of files. PHP files and `.htaccess` in `uploads` are always read. Reading less also means less of the kernel's file cache charged to the service, which is what fills its memory limit. On a real server with a cold cache, disk I/O is what counts most; the idle priority still gives way to the sites.

`--timings` shows where the time goes: how long each check took, the slowest sites for each, and the slowest sites overall.

```sh
sudo wpatrol scan --timings
```

### Uninstalling

To remove wpatrol from a server, with its configuration, state and scheduled scans:

```sh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --uninstall --purge
```

On servers without `sudo`, the same command without `sudo`. It works even if the program was already deleted by hand.

What is removed:

| | as root | as a user |
|---|---|---|
| Scheduled scan | systemd timers and services of the scan and of the feed (stopped and disabled), overrides made with `systemctl edit` (`wpatrol.service.d/`), or `/etc/cron.d/wpatrol`. The "failed" state of the last run is reset, so that monitoring such as Prometheus/Grafana stops reporting it | the `# BEGIN wpatrol` … `# END wpatrol` block of the crontab; the other lines stay |
| Program | `/usr/local/bin/wpatrol` and the previous version `wpatrol.prev` | `~/.local/bin/wpatrol` and `wpatrol.prev` |
| Configuration (only with `--purge`) | `/etc/wpatrol` | `~/.config/wpatrol` |
| State (only with `--purge`) | `/var/lib/wpatrol`: problems already notified, caches, approved administrators (`admins.json`, with logins and emails) | `~/.local/state/wpatrol` |
| Events (only with `--purge`) | `/var/log/wpatrol` (an events file elsewhere must be deleted by hand) | in the state directory |

Without `--purge`, configuration and state stay on the server: wpatrol can be installed again later without configuring it again and without getting the notifications already sent once more.

**Outside the server**, if the server must stop sending notifications:
- on Discord, delete the webhook used only by that server (channel settings → Integrations → Webhooks); on Slack, remove its webhook from the Slack app (Incoming Webhooks); on Telegram, remove the bot from the chat, or revoke its token with @BotFather (`/revoke`) if it served only that server;
- for Amazon SES with access keys, deactivate or delete the keys of the IAM user dedicated to that server;
- if the server is gone, expect its weekly summary to stop arriving: that is normal.

**By hand**, without the installer:

```sh
sudo wpatrol schedule remove                 # systemd timer/service or cron entry
sudo rm -rf /etc/systemd/system/wpatrol.service.d && sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/wpatrol /usr/local/bin/wpatrol.prev
sudo rm -rf /etc/wpatrol /var/lib/wpatrol /var/log/wpatrol   # configuration, state, events
```

## Usage

```sh
# List the WordPress installations found (default: /home, /var/www, /srv)
sudo wpatrol sites

# Search only some directories, skipping others
sudo wpatrol sites --root /home --exclude /home/backup

# JSON output
sudo wpatrol sites --json

# Scan every installation found
sudo wpatrol scan
sudo wpatrol scan --json

# Scan and send the new problems to the configured channels
sudo wpatrol scan --notify

# Approve the legitimate changes reported (administrators, site addresses,
# new cron events of mu-plugins, files of premium or custom plugins and
# themes): shows everything and asks for confirmation
sudo wpatrol approve shop-example-com
sudo wpatrol approve --all

# Full results of the last scan, or of an earlier one, without scanning again
sudo wpatrol report
sudo wpatrol report --list

# Administrators of every site
sudo wpatrol admins list

wpatrol version
```

Run it as root to read the files of every user.

### Colors and emoji

In a terminal the output is colored and uses emoji for the severity: 🔴 critical, 🟠 high, 🟡 medium, 🔵 low, ⚪ info, ⚠️ for checks that could not run and ✅ when there is nothing to report.

When the output does not go to a terminal (systemd log, cron, pipe, file), wpatrol writes plain text, without colors or emoji. `--color always` and `--color never` force it; the `NO_COLOR` environment variable turns colors off.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed, nothing to report |
| 1 | Scan completed, problems reported at the chosen level (and severity, with `--severity`) |
| 2 | No problem found but some checks could not run, notifications failed, or wpatrol failed |

### Levels

As in PHPStan, a **level** decides what scans show and notify. Each level adds to the one before. The default is **3**:

| Level | Adds | Examples |
|---|---|---|
| 1 | signs of compromise, high and critical | malware, modified files of the core or of plugins, PHP in `uploads`, new administrator, changed `siteurl`, injected code |
| 2 | medium compromise; high and critical exposure | hidden iframes and redirects in the database, new cron hooks of mu-plugins; serious vulnerabilities, downloadable dumps and `.env`, example secret keys, `wp-config.php` readable by other users, WordPress without its security fixes |
| 3 | medium exposure | medium vulnerabilities, archives in the web root, `.git` in the web root, errors shown to visitors, `debug.log` in the web root |
| 4 | medium hygiene; low compromise and exposure | PHP out of support, plugins closed on wordpress.org (not for security), unusual database growth, backups protected only by `.htaccess` |
| 5 or `max` | everything | administrators without 2FA, `DISALLOW_FILE_EDIT`, abandoned plugins, XML-RPC, database health, available updates |

```yaml
level: 3
```

```sh
wpatrol scan --level 1      # only signs of an attack
wpatrol scan --level max    # everything
```

**Only some severities on screen.** `--severity` shows only the findings of a severity or higher, among those of the level: `--severity critical` only the critical ones, `--severity high` high and critical. It filters the output (text and JSON) and the exit code, not notifications and events; checks that could not run are always shown.

```sh
sudo wpatrol scan --severity critical
```

- **Categories.** Every finding has a category, which with the severity decides the level:
  - **compromise**: was the site attacked? (`core-integrity`, `uploads-php`, `content-malware`, `plugin-integrity`, `admin-users`, `database`);
  - **exposure**: can an attacker use it now? (`vulnerabilities`, `sensitive-files`, `permissions`, `hardening`, `http`, and from `outdated` WordPress without its security fixes and plugins closed for security);
  - **hygiene**: does it make an attack easier? (`outdated`, 2FA, `DISALLOW_FILE_EDIT`, sites with the same system user, XML-RPC, user enumeration, unusual database growth);
  - **maintenance**: the health of the site (`db-health`, active plugins missing on disk).

  The category is in the JSON output and in the events.
- **The level is stated.** The first line of a scan names it ("Checked 12 site(s) at level 3"); notifications name it at the end, in the footer of Discord, Slack and Telegram messages and in the email signature.
- **Below the level.** The scan says how many findings are below the level and not shown; the periodic summary gives their number. Exit codes, notifications and the summary consider only the findings shown.
- **Events.** Events for the SIEM always contain everything, whatever the level: filter there.
- **Checks that could not run** are shown at every level: they are gaps in coverage, not problems of the site.
- **Lowering the level.** Findings already notified that fall below the new level are reported as resolved, once.

## Checks

| Check | What it reports | Severity |
|---|---|---|
| `core-integrity` | WordPress files that differ from the official checksums of wordpress.org (per version and locale) | critical for PHP, high for JavaScript, medium for other files |
| | Foreign PHP files in `wp-admin` and `wp-includes` | high |
| | Foreign PHP files in the core directory | high when the core is in a subdirectory (Bedrock, Radicle), medium in the classic layout |
| | PHP files in the web root of Bedrock and Radicle (`web/`, `public/`) other than `index.php` and `wp-config.php` | high |
| | Files with names used by known malware in `wp-admin`/`wp-includes` (`wp-vcd.php`, `wp-tmp.php`, `wp-feed.php`, `class.wp.php` of WP-VCD) | critical |
| | Files missing from `wp-admin` and `wp-includes` (saying whether a copy with a truncated name exists; `.txt` files such as `license.txt` are ignored) | medium |
| | Copies of core files with truncated names, left by an incomplete extraction of the archive | low |
| | Backup copies of core files (`load.php.orig`, `.bak`, `.old`…) | low |
| `uploads-php` | PHP code hidden in files with other extensions (the classic fake `.ico`) | critical |
| | PHP files in the `uploads` directory | high |
| | `.user.ini` or `php.ini` in `uploads`; `.htaccess` that enables PHP (`AddType application/x-httpd-php` and similar; Wordfence's block with `AddHandler cgi-script`, which disables it, is not reported) or has one of the dangerous directives listed under `content-malware` | high |
| | Names that hide a PHP extension (`photo.php.jpg`) | medium |
| `core-integrity` | `.user.ini` or `php.ini` in `wp-admin`/`wp-includes` | high |
| | `.htaccess` in `wp-admin`/`wp-includes` (often a protection added on purpose) | info |
| `content-malware` | Signatures of known malware in themes, plugins, mu-plugins and the other PHP files of `wp-content` (except `uploads`, which has its own check): WP-VCD, code decoded and run with `eval`, commands taken from the request and run, web shells (WSO, b374k, c99…), function names hidden with hex escapes, `include` of obfuscated paths, allow-list `.htaccess` (in the web root too) | critical |
| | JavaScript injected into the `.js` and `.php` files of themes and plugins: NDSW/NDSJ, addresses hidden as character codes (Balada Injector), `<script` in base64, `eval(atob(…))`, credit card skimmers | critical |
| | Obfuscated code appended to a script, scripts loaded from an IP address, SEO spam (hidden links to pharmacy and casino sites, "slot gacor" gambling spam, content shown only to Googlebot) | high (critical for cloaking to Googlebot) |
| | `.htaccess` of the web root and of `wp-content` with dangerous directives: `auto_prepend_file` or `auto_append_file` (except `none` and the loaders of known firewall plugins), redirects to another site only for the visitors or crawlers of search engines, PHP run in files with other extensions (`.jpg`, `.ico`, `.txt`…) | high |
| | Matches of the YARA rules configured in `malware_rules` (see [External YARA rules](#external-yara-rules)) | the severity or score of the rule, or high |
| `plugin-integrity` | Files of plugins and themes published on wordpress.org that differ from the official release of the installed version | critical for PHP, high for JavaScript |
| | PHP files added to plugins and themes of wordpress.org | high |
| | Premium or custom plugins and themes, and mu-plugins: PHP files changed or added without a new version or a new deploy | high (medium for JavaScript) |
| `outdated` | WordPress with security fixes not installed | high |
| | Plugins closed on wordpress.org for a security issue (for other reasons: medium) | high |
| | PHP version of the site without security fixes (less than 90 days to the end: low) | medium |
| | Plugins and themes not updated by their author for over two years; WordPress at the last release of an old branch | low |
| | Available updates of plugins and themes | info |
| `sensitive-files` | Copies of `wp-config.php` served as text (`wp-config.php.bak`, `.old`, `.txt`, editor `.swp` files…) and `.env` with passwords or keys in the web root | critical (high for `wp-config` copies without credentials, medium for `.env` without secrets) |
| | Database dumps (`.sql`, `.sql.gz`, `.mysql`…) in the web root | high |
| | Archives (`.zip`, `.tar.gz`, `.7z`, `.wpress`…) in the web root, often backups of the whole site | medium |
| | Backups of backup plugins (UpdraftPlus, All-in-One WP Migration, Duplicator, BackWPup, WPvivid…) in their directories inside the web root, one finding per directory | low |
| | Dumps and archives in a Bedrock/Radicle project outside the web root (not reachable from the web) | low |
| `database` | Site address (`home`) or WordPress address (`siteurl`) changed from the approved reference | high |
| | Code injected into options, content, page builder data and cron events: malicious PHP, obfuscated JavaScript, scripts from IP addresses | critical (PHP), high |
| | Cron event handled by code in `uploads` or among the files of `wp-content` (outside plugins, themes and drop-ins) | high |
| | New cron event handled by a mu-plugin or a drop-in (to approve) | medium |
| | Hidden iframes, redirects that depend on the visitor | medium |
| | Active plugin pointing outside the plugins directory | high |
| | Active plugin that no longer exists on disk | low |
| `db-health` | Unusual growth of users, published posts and pages, options compared with the site's history | medium |
| | Autoloaded options over 800 KB, expired transients piling up, full Action Scheduler queues, too many revisions, orphaned metadata | low |
| | Table that grew unusually | info |
| `vulnerabilities` | Versions of core, plugins and themes with known vulnerabilities (Wordfence Intelligence feed, needs a free API key) | from the CVSS score: critical ≥ 9, high ≥ 7, medium ≥ 4; one level less for inactive plugins and themes |
| `permissions` | `wp-config.php` or `.env` readable by every user of the server (and reachable: the directories above can be traversed) | high with sites of several users, medium otherwise |
| | Configuration readable by a group shared with sites of other users | high |
| | World-writable directories and PHP files (777, 666) | high (medium for other files) |
| | Several sites with the same system user | low |
| `hardening` | Secret keys (salts) left at their example value; `allow_url_include` or an unknown `auto_prepend_file` in `.user.ini`/`php.ini` | high |
| | Errors shown to visitors (`WP_DEBUG` without `WP_DEBUG_DISPLAY` false), `debug.log` in the web root, `.git`/`.svn`/`.hg` in the web root, secret keys equal to another site's, `display_errors` on | medium |
| | `DISALLOW_FILE_EDIT` not set (theme and plugin editor in the dashboard) | low |
| `http` (optional) | Files reported by `sensitive-files` and `hardening` that can really be downloaded: the severity goes up one level (high at least); when the web server denies them it goes down to low | high, critical |
| | Requests for `.php` files in `uploads` passed to PHP, directory listing on in `uploads` | medium |
| | XML-RPC on, user names that can be listed (REST API, `?author=1`), only with `http.probes` | low |
| `admin-users` | New administrator (created or promoted), changed email or login of an administrator, role that gets administrator permissions. They stay reported until approved | high |
| | Administrator removed or demoted | medium |
| | New application password of an administrator | high |
| | Administrators without two-factor authentication (Two Factor, Solid Security, WP 2FA, Wordfence Login Security) | low |
| | First check of a site: list of the administrators recorded as the reference, to review once | medium (once) |

### Themes and plugins

The `content-malware` check looks in themes and plugins for **precise signatures** of known malware, not generic constructs: `base64_decode` alone, for example, is used by many legitimate plugins and is not reported. On 15 of the most popular plugins (WooCommerce, Elementor, Yoast, Jetpack…, 540 MB, about 24,000 PHP files) it gives no false positives.

Besides PHP files, the **`.js`** files of themes and plugins are checked, because many recent infections inject JavaScript: redirects to scams, fake browser updates, skimmers that steal credit cards from WooCommerce checkout pages. The PHP files, which produce the HTML, are searched for injected scripts and SEO spam too:

- **NDSW/NDSJ**: the loader that appends itself to every `.js` file of a site (`if(typeof ndsw===undefined)…HttpClient`);
- **addresses hidden as character codes**: `String.fromCharCode(104,116,116,112…)` and `chr(104).chr(116)…` spell "http", typical of Balada Injector;
- **`<script` encoded in base64** and decoded where it is printed; **`eval` of decoded code** (`atob`, `unescape`, `fromCharCode`);
- **skimmers**: code obfuscated with javascript-obfuscator (dozens of `_0x…` names) that names card fields (`cardnumber`, `cvv`…) and sends data with an image or a beacon. Payment plugins read the same fields, but in plain code;
- **obfuscated code appended** to an otherwise plain script (high): injections append themselves to files, while scripts obfuscated by their authors are obfuscated from the start;
- **scripts loaded from an IP address** (high);
- **SEO spam** (high): hidden links (`display:none`, `left:-9999px`, `font-size:0`) to pharmacy, casino and loan sites; Indonesian gambling spam ("slot gacor", "judi online", "togel"), whose words legitimate sites never print; pages that check whether the visitor is Googlebot and show only to it content fetched from another site (cloaking, critical).

The new signatures were tested on the 50 most installed plugins of wordpress.org, the WooCommerce payment plugins (Stripe, WooPayments, PayPal), the main anti-spam plugins and 10 themes (Astra, Kadence, GeneratePress, OceanWP, Blocksy, Neve, Hello Elementor, the Twenty themes…): nearly 39,000 `.php` and `.js` files, with no false positives. JavaScript signatures are not searched in the database, where injections have checks of their own.

To repeat the test on a directory of unpacked plugins and themes: `WPATROL_CORPUS=/path go test ./internal/checks -run Corpus -v`. Every file that matches a signature fails the test.

- **Bedrock and Radicle**: besides `wp-content` (`web/app`, `public/content`), the project directories with PHP code outside the web root are checked: `app/`, `config/`, `resources/`, `routes/`, `bootstrap/` and `vendor/`. For Radicle this is essential, because the theme's code is in `app/` and `resources/`, not in the theme directory. `storage/` (caches and compiled views) is left out. On a real Bedrock project with Acorn (the Laravel components in `vendor/`, 15,000 PHP files) there are no false positives.
- The directories of security plugins (Wordfence, Sucuri, NinjaFirewall…) are not checked, because they contain malware signatures themselves. The same goes for caches, logs and backup directories. Their `.htaccess` files are read all the same.
- Files up to 2 MB are read entirely; larger ones only at the beginning and at the end, where code is usually injected.
- **Result cache**: the result of every file is saved in `/var/lib/wpatrol/content-cache/` (one file per site, loaded in memory only while that site is scanned, so memory depends on the largest site and not on the number of sites), and a file is read again only when its size, modification time, *change time* or inode changes. The change time cannot be faked with `touch`, so a modified file is always read again. `.htaccess` files are not cached: they are read at every scan. With the 15 plugins above, the first scan takes about 3 s and the next ones about 0.7 s.

### External YARA rules

wpatrol's signatures are written and tested by hand: precise, but few. Rule sets maintained by others cover many more malware families, mostly in YARA format, and `content-malware` can add them to its own signatures:

```yaml
malware_rules:
  paths: [/etc/wpatrol/rules]        # .yar/.yara files, or directories of them
  disable: [SUSP_*, ObfuscatedPhp]   # names or patterns of rules never reported
```

- **wpatrol ships no rules and downloads none.** You choose the rule sets, check their licenses (some forbid commercial use, others are GPL) and keep them up to date, for example with a cron job that downloads the new releases. The cache of the results is renewed by itself whenever the rule files change.
- **The engine is wpatrol's own, in Go**: the binary stays static, without libyara and without `yara` on the server. It implements the part of YARA used by rules for PHP and JavaScript: text strings (`nocase`, `wide`, `ascii`, `fullword`, `private`), hex strings with wildcards, jumps and alternatives, regular expressions, `and`/`or`/`not`, counts (`#a`), offsets (`@a[i]`, `!a[i]`, `at`, `in`), `any`/`all`/`none`/`N of`, `filesize`, `uint16(…)` and similar, arithmetic, references to other rules, `global` and `private` rules, `include`, and `hash.md5`/`sha1`/`sha256` (used by lists of legitimate files).
- **Rules that need anything else are skipped, not silently ignored**: modules such as `pe` and `math`, `for` loops, the `xor` and `base64` modifiers, regular expressions with backreferences or lookarounds (Go's RE2 does not have them), `\b` in `wide` expressions. Rules with errors are skipped too. These features mostly serve rules for Windows executables and documents. The scan says how many were skipped; `wpatrol config check` lists them with the reason.
- The rules are looked for in the `.php` and `.js` files that `content-malware` reads, after the built-in signatures. The severity is the one the rule declares in its meta section (`severity = "critical"`), or comes from its `score`, as in the rules of YARA Forge and signature-base: critical from 80, high from 60, medium below. It is **high** for rules with neither. When several rules match a file, the most severe one is reported. The message names the rule, its file and its `description`.
- A path or a file that cannot be read, a malformed or empty file, or a set without a rule to look for, does not stop the scans: the built-in signatures and the rules of the other files still run, and `content-malware` is reported as not fully checked on every site, with the reason.
- Files larger than 2 MB are read only at the beginning and at the end (see above): `filesize` and the offsets are those of the real file, but a condition on the part not read, such as a hash of the whole file, is false.
- **wpatrol trusts the rule files as little as it can**, because others write them:
  - Directories and `include` only lead to `.yar` and `.yara` files under `paths`, also through symbolic links.
  - When wpatrol runs as root, everything on the way to a rule file (the directories from `/` down, the links, the file) must belong to root and not be writable by others; otherwise the file is refused. So rules cannot be in the home of a user, and a job that updates them must run as root.
  - Rules far larger than any real one are skipped, or the whole file is when it cannot be read any further. Reading the rules may take one minute at most. On a file that takes the rules more than 10 seconds, only the built-in signatures are used. The rules have 15 minutes for each site and one hour for the whole scan: on a server with very many files the first scans may not be enough. The files left out are reported in the error of `content-malware`, and the next scan goes on from there.

**False positives.** Generic rules ("suspicious" code, obfuscation) flag many legitimate plugins. Try a rule set on a directory of popular plugins and themes before using it: every match fails the test.

```sh
WPATROL_CORPUS=/path/to/plugins WPATROL_RULES=/etc/wpatrol/rules go test ./internal/checks -run Corpus -v
```

On WordPress 7.2 with 11 popular plugins (WooCommerce, Elementor, Yoast SEO, Jetpack, Contact Form 7, Akismet, WPForms, UpdraftPlus, All in One SEO, LiteSpeed Cache, Classic Editor: 21,856 `.php` and `.js` files), in January 2027. Time and peak memory are those of the first complete scan, on 2 cores of an Apple M4:

| Rule set | Rules loaded | Skipped | Files flagged | First scan | Memory |
|---|---|---|---|---|---|
| none | | | 0 | 3 s | 34 MB |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) core | 4,797 | 290 | 0 | 17 s | 114 MB |
| [signature-base](https://github.com/Neo23x0/signature-base) `thor-webshells.yar` | 624 | 0 | 0 | 4 s | 41 MB |
| signature-base `gen_webshells.yar` | 40 | 19 | 0 | 5 s | 39 MB |
| [php-malware-finder](https://github.com/jvoisin/php-malware-finder) `php.yar` | 10 | 0 | 279 | 38 s | 41 MB |

The rules of php-malware-finder are generic by design (`NonPrintableChars` alone flags 128 files, `ObfuscatedPhp` 105): with wpatrol they are a source of false positives at every scan.

Later scans only read the files that changed, as for the built-in signatures. But **every change of the rule files discards the results of every site**, and the next scan reads all their files again: on a server with many sites, where the scheduled scan is limited to half a CPU, update the rules every week rather than every day.

### Integrity of plugins and themes

Malware is often added inside legitimate files of plugins and themes, where signatures do not always find it. The `plugin-integrity` check compares the files with a trusted reference, as `core-integrity` does for the core.

**Plugins and themes published on wordpress.org.** Every file is compared with the official release of the installed version: the checksums published by wordpress.org for plugins, the zip of the version for themes.
- Modified PHP: critical. Modified JavaScript: high (it is where credit card skimmers end up). Added PHP: high.
- Files that plugins write in their own directory (caches, JSON, images) are not considered.
- The copies included in the WordPress package (Hello Dolly, Akismet, the default themes) may differ from the release of the plugin: they are recognized with the core checksums.
- The official checksums are cached per version, so later scans do not download them again.
- A custom plugin that uses the same name as one published on wordpress.org is recognized (most official files are missing) and treated as custom.

**Premium and custom plugins and themes, and mu-plugins.** Without a public release, at the first scan wpatrol records a **reference** of their PHP and JavaScript files. From then on it reports the files changed or added **without a new version and without a new deploy**: an update (the version changes) and a deploy with Deployer or Capistrano (the release changes) renew the reference by themselves. For legitimate changes made otherwise (for example a custom plugin updated with `git pull` without changing its version):

```sh
sudo wpatrol approve <site>     # shows everything waiting and asks for confirmation
sudo wpatrol approve --all --yes
```

(`wpatrol integrity approve` does the same for plugins and themes only.)

On 15 of the most popular plugins and a default theme, installed from the official zips, the check gives no false positives. The first scan takes about 2 seconds, the next ones about 1 second thanks to the hash cache.

### Permissions and isolation between sites

On a server with many sites, the first compromised site reaches the others if permissions allow it. The `permissions` check only reads file metadata and judges access as the kernel does. A `wp-config.php` with mode 644 counts only if **every directory above** can be traversed by other users: with the user's home at 750, for example, the file is not reachable and is not reported.

- **Configuration readable by everyone** (`wp-config.php`, `.env`): it holds the database password. High when the server has sites of several users, because a compromised site reads the passwords of the others; medium otherwise. Fix: `chmod 640`, or 600 if PHP runs as the owner of the file (as on RunCloud).
- **Shared group:** configuration readable by a group (for example `www-data`) also used by configurations of sites of other users: high.
- **World-writable:** directories with mode 777 and PHP files with mode 666 inside the site (`uploads` included, even when linked to `shared/`): high. Anyone on the server can add or change code.
- **Sites with the same system user:** low, for information. There is no isolation between them, so it is a choice to make knowingly, for example by separating sites of different customers.

### WordPress configuration

The `hardening` check reads the configuration as text, with the same logic used for the database credentials. For Bedrock and Radicle it reads `config/application.php`, then the file of the environment named by `WP_ENV` (`production` if missing), whose settings win, as in Bedrock. It reports:

- **secret keys** (`AUTH_KEY`, `NONCE_SALT`…) left at their example value (`put your unique phrase here`, `generateme` of Bedrock's `.env`): anyone can forge login cookies. High. Keys **equal to another site's** on the server, typical of a copied configuration: medium;
- **errors shown to visitors:** `WP_DEBUG` on without `WP_DEBUG_DISPLAY` false, because WordPress shows them by default. They reveal paths and details of the site: medium;
- **`debug.log` in the web root:** it can be downloaded and holds paths, queries and sometimes personal data: medium;
- **`.git`, `.svn`, `.hg` in the web root:** code and history can be downloaded unless the web server blocks them: medium;
- **`.user.ini`/`php.ini` in the web root** with `allow_url_include` on or an unknown `auto_prepend_file` (a known way to keep malware running; Wordfence's firewall loader is recognized): high. `display_errors` on: medium;
- **`DISALLOW_FILE_EDIT` not set:** whoever gets an administrator account can write PHP from the theme and plugin editor of the dashboard. Low. Bedrock sets it already.

### Database

Many attacks leave no files: they change the database. The `database` check connects like `admin-users`, read-only and with the credentials of the site's configuration, and looks for:

- **Changed site addresses.** `home` (where visitors go) and `siteurl` (where WordPress lives), of every site and sub-site, compared with a reference recorded at the first scan. Changing them is the quickest way to redirect a site to the attacker's. A legitimate change (new domain, move to HTTPS) is approved with `wpatrol approve <site>`.
- **Injected code** in options (widgets, theme settings, tracking codes) and content (posts, pages, products). The signatures are precise: obfuscated JavaScript (`eval(atob(…))`, `document.write(unescape(…))`, "packed" code, javascript-obfuscator `_0x…` names, long `String.fromCharCode` sequences), scripts loaded from IP addresses, hidden iframes, redirects that depend on referrer, user agent or cookies, and PHP backdoors stored in options (with the `content-malware` signatures). Google Analytics, Tag Manager (its hidden iframe included), the Facebook pixel, embeds and chat widgets are not reported. Caches (`_transient_*`), revisions and the trash are left out. The database already filters the candidate rows, so the check is light even on large sites.
- **Page builder data** in `postmeta`: Elementor (its Custom Code too), Beaver Builder, Bricks, Oxygen, Breakdance, Themify, Cornerstone. Only the rows with their keys are read, through the index on `meta_key`: on WooCommerce `postmeta` has millions of rows, but page builder rows are one per page. JSON data (Elementor, Breakdance, Oxygen) is decoded before the check, because the HTML is escaped there. Divi and WPBakery store into the content of the page, already checked.
- **Cron events** (WP-Cron, the `cron` option). Malware can register an event that reinstalls it every hour after a cleanup. The hooks of plugins are not declared anywhere, so wpatrol does not judge them: it looks for the name of every hook in the PHP files of the places where plugins do not live.
  - If the hook appears in a file of `uploads` or among the files of `wp-content` that are not drop-ins, it is high, also at the first scan.
  - If it appears in a mu-plugin or a drop-in (`object-cache.php`, `advanced-cache.php`…), it is medium, but only when the hook is new compared with the reference. The first scan records the hooks present; a new, legitimate hook is approved with `wpatrol approve <site>`.
  - A hook that appears in no file does nothing, because the plugin that handled it is gone, and is not reported.
  - The arguments of the events are searched with the injected code signatures.
- **Suspicious active plugins.** An `active_plugins` entry pointing outside the plugins directory makes WordPress load that file at every request: high. An active plugin that no longer exists on disk is a harmless leftover: low.

Findings about injected code name the row (option or post) and give an excerpt: the code must be removed from the database, and the cause found (usually a vulnerable plugin or a stolen password).

The other metadata (`postmeta` outside page builders, `usermeta`, `termmeta`) is not checked.

### Database health

The `db-health` check measures the database at every scan and compares every site with **its own history**, without fixed thresholds: the same number of users is normal for a shop and unusual for a blog. The history, one sample a day for 60 days, is in the state directory (`db-history/`).

**Security signs** (medium): an unusual growth in a day of:
- users: mass registrations by bots;
- published posts and pages: SEO spam;
- options: malware or faulty plugins.

A growth is unusual when it is above a minimum (50 users, 50 posts, 500 options) and more than **5 times the largest daily growth of the last 4 weeks**. The largest, not the average: last month's sales, campaigns and imports are part of what is normal for that site. The day after an import, the threshold rises accordingly.

The check starts judging after 7 days of history. Days without scans divide the growth. The finding names the day and has the same text for every scan of that day: one notification a day while the growth continues, then it resolves by itself.

**Health** (low, maintenance category: shown only at level 5), with the remedy:
- **autoloaded** options over 800 KB, the threshold of WordPress's Site Health, with the three largest;
- over 1,000 **expired transients**;
- over 100,000 completed, failed or canceled actions in the **Action Scheduler** queue (WooCommerce);
- over 10,000 **revisions**, more than three per published post or page;
- over 10,000 **orphaned** rows of `postmeta` or `commentmeta`, belonging to deleted content. This query reads the whole table, so it runs once a week and only for tables up to 3 million rows.

Numbers are given as orders of magnitude ("more than 10,000"), so that a finding does not change at every scan.

**Tables** that grew unusually, more than 100 MB in a day with the same rule: info.

**Load.** Every scan runs counts on small tables (users, options), a count of `posts` by type and status covered by its index, and a read of `information_schema`. The rest of `postmeta` is not read. The check can be excluded per site with [`skip`](#excluding-a-check-on-some-sites).

### Outdated or abandoned software

Even without known vulnerabilities, software that gets no more fixes is a risk. The `outdated` check uses the public APIs of wordpress.org (answers cached for 20 hours in the state directory) and the PHP-FPM configuration:

- **WordPress with security fixes not installed** (e.g. 6.4.2 when 6.4.14 is out on the 6.4 branch): high, with the version to update to. The last release of an old branch, which still gets fixes, is low.
- **Plugins closed on wordpress.org:** they will get no more updates. High if the reason is a security issue (often never fixed), medium for other reasons. Remove or replace them.
- **Abandoned plugins and themes,** not updated by their author for over two years: low.
- **Available updates:** a list per site, for information.
- **PHP out of support:** the version serving each site is read from the PHP-FPM pools (RunCloud, Plesk, Debian/Ubuntu, Remi), from the name of the pool, the paths in it or the user. A version without security fixes is medium, one less than 90 days from the end is low. The end-of-life dates are php.net's and are updated with the releases of wpatrol. Without root the pools are often unreadable, and the PHP check is skipped silently.

Premium plugins and themes are not on wordpress.org and are not considered, except by the vulnerability check.

### Known vulnerabilities

The `vulnerabilities` check makes an inventory of every site (core version, plugins and themes with the versions read from their headers, as WordPress does) and compares it with the vulnerability feed of **Wordfence Intelligence**.

**Turning it on.** The feed is free but needs an API key: create an account on wordfence.com and generate the key in the Wordfence Intelligence section, then add it to the configuration:

```yaml
vulnerabilities:
  wordfence_api_key: ...
```

Without a key the check does not run, and the scan says so in a note.

**What it reports.** One finding for every vulnerable plugin, theme or core, also when there are several vulnerabilities. It gives the most serious one (title, CVE, CVSS score), how many there are in all, the **version to install to fix them all** and the link to the entry on wordfence.com. If a vulnerability has no fix yet, the message says to remove or replace the plugin.
- **Severity** from the CVSS score: critical from 9, high from 7, medium from 4 (and without a score), low below.
- **Inactive plugins and themes** (when the database can be read, as for `admin-users`): one level less, because their files often stay reachable from the web. On multisite networks the severity is not lowered.
- Versions are compared as PHP's `version_compare` does, verified on thousands of pairs, and fixes backported to old branches are taken into account (e.g. core 6.0.7).

**Feed updates, separate from scans.** The feed weighs over 120 MB, and Wordfence allows downloading it **once every 30 minutes per key**. For this reason it is not downloaded during scans, which start together on every server at the same times, but by a small hourly job installed by `wpatrol schedule install`:
- the job (`wpatrol vulnerabilities update`) runs **every hour at a different minute on every server**, derived from the machine identifier (`/etc/machine-id`), so servers spread over the hour by themselves, without configuration;
- it downloads only when the copy is more than a day old, so it almost always does nothing. Every server downloads about once a day: with a limit of 48 downloads a day per key, **the same key is enough for dozens of servers**;
- if Wordfence answers 429 (another server with the same key has just downloaded), the job notes the time given, keeps using the existing copy (up to a week) and tries again the next hour. It is not an error, and the service does not show up as "failed";
- scans use the local copy. They download only if the job is not installed or the server has no copy yet.

```sh
sudo wpatrol vulnerabilities update           # update now, if the copy is more than a day old
sudo wpatrol vulnerabilities update --force   # download anyway (respecting any wait)
```

**Feed and privacy.** The feed is downloaded at most once a day and kept in `vulnerabilities.gob` in the state directory. If the download fails, the existing copy is used for up to a week. The full feed weighs over 100 MB, but it is read one record at a time: memory stays around 30 MB. wpatrol **sends nothing about the sites to Wordfence**: it downloads the whole feed and compares on the server. The vulnerability data belongs to Wordfence Intelligence (Defiant Inc.), under its [terms of use](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/).

### Administrators

The `admin-users` check reads from the database the users who can take over the site and compares them with an **approved reference**.

**Who counts as an administrator.** Whoever has the `administrator` role, and anyone who has, through their role or directly, a permission that allows running code or creating and promoting users: `manage_options`, `edit_users`, `create_users`, `promote_users`, `install_plugins`, `upload_plugins`, `edit_plugins`, `activate_plugins`, `install_themes`, `upload_themes`, `edit_themes`, `edit_files`, `update_core`, `unfiltered_upload` and the network permissions of multisite. This also catches whoever gives a harmless role the permissions of an administrator without creating new administrators. WooCommerce shop managers are not counted, because WooCommerce lets them edit only customers. The database also shows the administrators that malware hides from the user list of the dashboard.

**Multisite.** The super admins of the network and the administrators of every sub-site are checked, with the roles of each sub-site. Deleted sub-sites are left out. As in WordPress, an installation is a multisite if its configuration enables it (the `MULTISITE` constant in `wp-config.php`, or in `config/application.php` for Bedrock and Radicle). Multisite tables left in the database of a site that was a network once do not count.

**How it works.**
1. **First check:** the current administrators become the reference, and a finding lists them, to review once. Forgotten accounts are often found right there.
2. **Changes:** every change (new administrator, changed email or login, role with new permissions, administrator removed) becomes a finding that gives the command to approve it. It is notified once, but shows up in every scan and in the summary until approved.
3. **Approval:** `wpatrol approve <site>` (or `--all` for every site of the server) shows the differences, asks for confirmation (`--yes` for scripts) and records the current situation as the new reference, together with the other changes waiting (site addresses, plugins and themes). `wpatrol admins approve` does the same for administrators only.

**Application passwords.** An attacker who gets in as an administrator often creates an application password: it gives access to the REST API without the password and survives a password change. The application passwords of administrators are part of the reference, and a new one is high, with its name and creation date, until approved. Those that exist at the first check (or when wpatrol is updated) enter the reference without findings.

**Two-factor authentication.** For every site wpatrol lists the administrators without 2FA configured with one of the recognized plugins: Two Factor, Solid Security, WP 2FA, Wordfence Login Security. Low, hygiene category: shown at level 5. With another 2FA plugin the finding is a false positive: hide it with an `ignore` pattern, or ask for the plugin to be added.

With deploys by Deployer or Capistrano, the reference stays valid from one release to the next. The references are in `admins.json` in the state directory (`/var/lib/wpatrol`), with the logins and emails of the administrators.

There is on purpose no automatic approval by email domain (e.g. "approve whoever has an @mydomain address"): WordPress does not verify emails, and whoever creates an administrator can give it any address.

**Database credentials.** wpatrol reads them, without running anything:
- from `wp-config.php` (also one directory above the web root), following `include`/`require` with a fixed path, such as a secrets file outside the web root;
- from the `.env` of Bedrock and Radicle (`DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PREFIX` or `DATABASE_URL`);
- `getenv()` and `env()` are resolved with the `.env` next to the configuration or in the project.

`$table_prefix`, `CUSTOM_USER_TABLE` and `CUSTOM_USER_META_TABLE` are respected.

`DB_HOST` is read as PHP does: `localhost` uses the socket (looked for in the standard paths of MySQL and MariaDB), then `host:port`, `host:/path/to/socket`, IPv6 in square brackets and the `p:` prefix. The connection is encrypted when the server supports it, as managed databases of cloud providers require. The certificate is verified if the configuration names a CA (`MYSQL_SSL_CA`), as WordPress does.

**When the check cannot run** it says why, instead of skipping the site:
- credentials taken from environment variables of the web server or PHP-FPM;
- configurations that differ per environment (`DB_NAME` defined more than once with different values) or computed values;
- database not reachable, for example a host visible only from Docker containers;
- credentials refused;
- HyperDB/LudicrousDB (configuration in `db-config.php`) and SQLite are not supported.

### Dumps, archives and copies of the configuration

Everything in the web root can be downloaded from a browser, unless the web server blocks it. By default wpatrol makes no HTTP requests to the sites, so it does not know whether a file can really be reached: it reports it from its name and location. The optional HTTP checks verify it. Files are read in two cases only, to tell serious cases from harmless ones: copies of `wp-config.php` (to see whether they contain `DB_PASSWORD`) and `.sql` files inside plugins and themes.

- **Plugins and themes** often contain archives (demo content) and `.sql` schemas (LiteSpeed Cache, for example), so archives are ignored there and a `.sql` is reported only if it is a real dump. It is recognized by the header of mysqldump, MariaDB, phpMyAdmin or Adminer, or by the names of WordPress tables, also inside a `.gz` or `.bz2`. `vendor/`, `node_modules/`, caches and temporary directories of updates are left out.
- **In `uploads`** archives are often uploaded on purpose to be downloaded (a catalog, a press kit), so only the formats of backup programs (`.wpress`, `.jpa`, `.daf`) and archives with backup-like names (`backup`, `dump`, `db`, `sql`, `public_html`, `httpdocs`…, or exactly `wordpress.zip`) are reported. The directories where plugins keep the archives they distribute are not considered: SatisPress packages (`satispress-*`) and the downloadable products of WooCommerce (`woocommerce_uploads`), Easy Digital Downloads (`edd`) and Download Monitor (`dlm_uploads`). `.sql` dumps are always reported, everywhere.
- **Backup plugin directories** are protected with an `.htaccess`, which Apache reads and nginx ignores. On nginx the backups can be downloaded by anyone who guesses the name. The finding is low: shown from level 4. The best remedy is keeping backups on external storage (S3, Google Drive…) instead of on the server, or denying the directory in the web server configuration.
- Compressed web assets (`style.css.gz`, `sitemap.xml.gz`) and templates (`.env.example`) are not reported.
- A `.env` in a test directory of a plugin or theme (`tests/`, `testenv/`, `fixtures/`…) belongs to a library and is the same for every site, like `dependencies/colinmollenhour/credis/testenv/.env` of Redis Object Cache: low instead of critical. It holds no secret of the site, but the web server can still serve it.
- A second WordPress installation in a subdirectory is checked as a site of its own.

### Optional HTTP checks

The other checks judge files by name and location. The `http` check asks the web server what it really serves. A backup protected by `.htaccess` is harmless with Apache and downloadable with nginx; an nginx rule, on the other hand, can deny a file that looks exposed. It is off by default; it is turned on in the configuration:

```yaml
http:
  enabled: true
  # connect_to: 127.0.0.1
  # probes: false
```

For every site it makes about twenty requests at most, one at a time, all GET and none that changes anything. The address is the one of the main site, as WordPress uses it: `WP_HOME` when the configuration defines it (`wp-config.php`, or the `.env` of Bedrock and Radicle), otherwise `home` from the database:

- **Files reported** by `sensitive-files` (dumps, archives, copies of the configuration, `.env`, one file of every backup directory) and by `hardening` (`debug.log`, `.git/HEAD`). Only the first 1024 bytes are downloaded. If the server serves them, the severity goes up one level, high at least, and the message says where they can be downloaded. If it denies them (403, 404, redirect, an HTML page instead of the file) it goes down to low: the file is still a copy to remove from the server. Copies of `wp-config.php` with the password are not requested.
- **PHP in `uploads`:** a `.php` file that does not exist is requested (no file is created). If PHP-FPM answers (`File not found.`, `No input file specified`), the server passes the files of `uploads` to PHP too: a PHP file uploaded there would run. Medium. If the server checks that the file exists before passing it to PHP, the test says nothing and nothing is reported.
- **Directory listing** on for `uploads/`: medium.
- **XML-RPC** on and **user names** that can be listed through the REST API or `?author=1`: low. These probes are off by default and turned on with `probes: true`, because fail2ban filters and firewall plugins (WP fail2ban, Wordfence…) take them for an attack. They are also WordPress's default behavior: hygiene category, level 5.

First of all wpatrol downloads the `style.css` of a theme and compares it with the file on disk. If they differ, the address does not serve this installation: the domain may point to another server, for example after a migration. Then nothing is lowered, and the site shows up among the checks that could not run. A site protected by a password (401) is skipped without findings. The message says what the server answered: a redirect from `http://` to the same address in `https://` means that the site is served in https while its address in WordPress (Settings → General) is still `http://`, to be updated.

**fail2ban and firewalls.** The requests leave from the server wpatrol runs on. For the sites hosted on that server they come from its **public IP**, all from the same address within minutes. A fail2ban jail (`wordpress`, `nginx-botsearch`…) or a firewall plugin can ban the server's own address. There are two remedies:
- add the server's addresses to `ignoreip` in `/etc/fail2ban/jail.local`, and to the allowed addresses of firewall plugins. Worth doing anyway, because WordPress makes requests to itself (WP-Cron, Site Health) from that address too:
  ```ini
  [DEFAULT]
  ignoreip = 127.0.0.1/8 ::1 <public IP of the server>
  ```
  then `sudo fail2ban-client reload`. An address already banned is released with `sudo fail2ban-client set <jail> unbanip <IP>`;
- `connect_to: 127.0.0.1`: the requests come from `127.0.0.1`, which fail2ban ignores by default.

**Reserved or floating IPs of cloud providers (and similar NAT).** If the domain points to an address that the provider routes to the server (a reserved, floating or elastic IP), the server's requests to itself go out, through the provider's network, and come back with a rewritten source (*hairpin NAT*): they come not from an address of the server but from an internal address of the provider, for example `10.x.x.x`. That is the address fail2ban bans, and from then on the server cannot reach its own sites: not even WP-Cron and Site Health. It cannot be read from the metadata: it shows in the nginx logs after a request of the server to one of its sites (`curl -sI https://<site>`), or with `tcpdump`. Add it to `ignoreip`; alternatively, `connect_to: 127.0.0.1` avoids the detour altogether.

With Cloudflare or another CDN the requests go through it, so wpatrol sees what a visitor sees, caches included. `connect_to` sends the requests to a chosen address instead, for example `127.0.0.1` to ask the local web server directly. The site name is still used for TLS and for the `Host` header.

### Legitimate PHP files in `uploads`

Some plugins write PHP files in `uploads`. wpatrol recognizes these cases and does not report them:
- **files without a PHP tag**, which PHP prints as text without running anything (for example QuoteUp's `index.php` with just "Sorry you don't have access");
- **data files protected by `exit`**: files whose first statement is an unconditional `exit` or `die`, like those where Sucuri and Smush keep settings and logs (`<?php exit(0); ?>` followed by the data). Nothing after that statement runs;
- **classes generated by Redux Framework** in `uploads/redux/` (customizer controls, extension compatibility);
- **guard files**: `index.php` files with only comments ("Silence is golden"), `exit`/`die`, a 403 response or the `ABSPATH` check;
- **compiled Twig templates**, like WPML's cache (`uploads/cache/wpml/twig/...`);
- **data-only files**, like the icon `charmap.php` of some page builders: only assignments of literal values, without function calls, includes or variables interpolated in strings;
- **archives** (`.zip`, `.tar.gz`, `.pdf` and similar) that contain PHP sources, for example SatisPress packages: the web server does not run them.

A file is reported anyway if it contains constructs typical of malware (`eval`, `system`, `base64_decode`, `$_POST` and similar), even when it looks like one of the cases above. Comments are removed taking strings into account, so a `//` inside a string cannot hide the code after it.

Some files contain, by design, code written by the administrators of the site, for example WP All Import's custom functions (`uploads/wpallimport/functions.php`). They are reported as info, and become high only if they contain suspicious constructs.

For every other file you know to be legitimate there is the `ignore` list in the configuration:

```yaml
ignore:
  - wp-content/uploads/my-plugin-cache/**                       # in any site
  - /home/acme/webapps/shop/wp-content/uploads/legacy/tool.php  # one file
```

Patterns without a leading `/` match at any depth, and `**` stands for any number of directories. In sites deployed with Deployer or Capistrano, a path can be written through `<app>/current`, which does not change at every deployment. Ignored problems are neither shown nor notified, but the scan says how many there are.

Notes:
- **Truncated names.** `wp core download` of WP-CLI up to 2.12 extracts WordPress's `.tar.gz` with PHP's `PharData`, which reads only the first 100 characters of a name ([WordPress Trac #65320](https://core.trac.wordpress.org/ticket/65320)). Since WordPress 7, some files in `wp-includes/php-ai-client/` have longer paths: they end up on disk with a truncated name and the real file is missing. wpatrol reports them in a single finding, with the number of files and the fix: reinstall the core with `wp core update --force --version=<version>`, which uses the `.zip` and works with any WP-CLI, then delete the truncated copies (`wp core verify-checksums` lists them as "File should not exist"). The WP-CLI fix is so far only in the nightly build (`wp cli update --nightly`): until the release after 2.12, better not use `wp core download` for WordPress 7. Truncated copies left next to the real files are grouped in a low finding.
- **Sites deployed with Deployer or Capistrano** (`<app>/releases/<n>` with the `<app>/current` link): only the release `current` points to is checked; the previous ones show up among the paths not checked. The site is named after the application, not after the release number, and a deployment does not notify its open problems again: they are recognized through `<app>/current`. `deploy.php` (the Deployer recipe) and `cachetool.phar` in the root are reported as low.
- **Allow-list `.htaccess`.** Some malware writes in every directory an `.htaccess` that denies every PHP file except a long list, mixing real WordPress names with its own (`gbb.php`, `zshop.php`, `wp-stylesheet.php`…). wpatrol recognizes it as critical and lists the allowed names that are not part of WordPress: they are the likely backdoors to look for.
- **Dangerous directives in `.htaccess`.** Redirects are reported only when a condition names a search engine and the address is not one of the site's own (`www` and subdomains included); hotlink protection, blocked bots and proxies for crawlers (`[P]`, prerender services) are not. The site's address is `WP_HOME` or, only when there is such a redirect to judge, the ones in the database; if they cannot be read the finding says so and is medium. Names are looked for in the text of the condition, which is not run: common disguises (`go+gle`) are recognized, more twisted ones may escape, and a condition that cannot be understood is reported as such, medium. The loaders of Wordfence, All In One WP Security and NinjaFirewall are recognized by name, except in temporary directories and `uploads`; every other file is reported on its own, so that one can be ignored. `AddType application/x-httpd-php .html` is reported like any other extension that is not PHP: if it is yours, ignore the finding. nginx ignores `.htaccess` files, but one with these directives is a sign of compromise there too. Of a file over 1 MB only the beginning and the end are read, and the scan names it among what was not checked.
- **Groups of files.** The `.listing` files left by `wget` when a site is copied over FTP become a single low finding. `.htaccess` files in many subdirectories of the core become a single high finding, because it is the typical behavior of some malware that blocks every file except its own; one or two in `wp-admin`/`wp-includes` stay info.
- **Modified `wp-config-sample.php`**: low, because WordPress never loads it; critical if it contains suspicious constructs.
- **Known files in the root.** The Wordfence firewall loader (`wordfence-waf.php`) is not reported if its content is the expected one, the inclusion of `wordfence/waf/bootstrap.php`. A file with the same name but other code is reported.
- Themes and plugins included in the WordPress package (`wp-content`) are not compared: they are updated or deleted independently of the core.
- `readme.html`, `license.txt` and the other files in the root of the core are often deleted on purpose: nothing is reported if they are missing.
- When a kind of problem shows up many times on the same site, the first 25 cases are listed and the rest is summarized in one line.
- Checksums are downloaded from `api.wordpress.org` once for every combination of version and locale.

## Configuration

wpatrol reads `/etc/wpatrol/config.yaml`, if it exists; `--config` names another file. The options given on the command line (`--root`, `--exclude`, `--max-depth`) win over the file.

```sh
wpatrol config example | sudo tee /etc/wpatrol/config.yaml   # commented example
sudo chmod 600 /etc/wpatrol/config.yaml                     # it holds secrets
sudo wpatrol config check                                     # validates and shows the settings
```

A misspelled key is an error, not a setting silently ignored. If the file holds secrets and other users can read it, wpatrol says so.

### Excluding a check on some sites

Some sites cannot pass a check for known reasons. The typical case is a database reachable only from containers, or credentials set in the environment of PHP-FPM. Without exclusions, those checks show up as "not checked" at every scan and, without other problems, the scan exits with code 2. `skip` excludes them:

```yaml
skip:
  - check: admin-users
    sites: [docker-site, /home/acme/webapps/legacy]
    reason: database reachable only from the containers
  - check: database
    sites: [docker-site, /home/acme/webapps/legacy]
  - check: db-health
    sites: [docker-site, /home/acme/webapps/legacy]
```

- **`check`** is the identifier of a check, as in the [Checks](#checks) table. A wrong name is a configuration error. Three checks use the database, `admin-users`, `database` and `db-health`: for a site without database access, exclude all three. `content-malware` and `uploads-php` connect to it only to learn the addresses of a site whose `.htaccess` has a suspicious redirect.
- **`sites`** takes the name of the site as `wpatrol sites` shows it, or a path. A path matches the web root, the project root or a directory above them: `/home/acme/webapps/legacy` matches every Deployer release. A name that matches no site gets a warning in the scan, because it is usually a typo or a site that is gone.
- **`reason`** is optional and shows in the output.

Excluded checks do not disappear silently: the scan lists them at the end as "excluded by the configuration", the periodic summary gives their number and the `scan` event their count. Problems of an excluded check that were already notified are reported as resolved.

To silence single files use `ignore` (see [Legitimate PHP files in `uploads`](#legitimate-php-files-in-uploads)). Not to check a site at all, use `discovery.exclude`.

The options, all optional:

| Option | Default | What it does |
|---|---|---|
| `server_name` | hostname | Name of the server in notifications |
| `level` | `3` | What scans and notifications show, from 1 (signs of an attack) to 5 or `max` (everything): see [Levels](#levels) |
| `state_dir` | `/var/lib/wpatrol` (`~/.local/state/wpatrol` without root) | Where wpatrol remembers notified problems, approved references and caches |
| `discovery.roots` | `/home`, `/var/www`, `/srv` (the home without root) | Directories searched for installations |
| `discovery.exclude` | none | Path prefixes to skip |
| `discovery.max_depth` | 8 | Maximum depth of the search |
| `ignore` | none | Glob patterns of paths not to report (without a leading `/` they match at any depth) |
| `notify.*` | | Channels and frequency of notifications: see [Notifications](#notifications) |
| `vulnerabilities.wordfence_api_key` | none | Turns on the check of known vulnerabilities: see [Known vulnerabilities](#known-vulnerabilities) |
| `skip` | none | Checks not run on some sites: see [Excluding a check on some sites](#excluding-a-check-on-some-sites) |
| `events.file` | none | Events file in JSON, one line per event, for Wazuh and other SIEMs: see [Events and Wazuh](#events-and-wazuh) |
| `events.syslog` | `false` | Also send the events to syslog/journald |
| `reports.dir` | `/var/log/wpatrol/reports` (`~/.local/state/wpatrol/reports` without root) | Where the full results of the scans are kept: see [Full results of the scans](#full-results-of-the-scans) |
| `reports.max_age` | `90d` | How long they are kept, in days (`30d`) or hours (`720h`), at most `3650d`; `0` saves none |
| `http.enabled` | `false` | Turns on the HTTP checks: see [Optional HTTP checks](#optional-http-checks) |
| `http.connect_to` | the DNS address | Send the HTTP requests to this address (for example `127.0.0.1`, without port), keeping the site name for TLS and `Host` |
| `http.probes` | `false` | Adds the XML-RPC and user enumeration probes, which fail2ban and firewall plugins take for an attack |
| `malware_rules.paths` | none | YARA rule files or directories added to the malware signatures: see [External YARA rules](#external-yara-rules) |
| `malware_rules.disable` | none | Names or patterns (`SUSP_*`) of rules never reported |
| `update.auto` | `off` | Releases installed by the daily update job: `off`, `patch`, `minor`, `all` (see [Automatic updates](#automatic-updates)) |
| `update.delay` | `2d` | How long a release must have been published before it is installed automatically |

`wpatrol config example` prints the complete, commented file; `wpatrol config check` shows the settings in use, HTTP checks included.

## Notifications

With `wpatrol scan --notify` problems are sent to the channels configured in `notify`:

- **Discord**, through a webhook (`notify.discord.webhook_url`): one message with one embed per site, colored after the highest severity.
- **Slack**, through an incoming webhook (`notify.slack.webhook_url`): one message with one attachment per site, colored the same way.
- **Telegram**, through a bot (`notify.telegram`): the same content, with the emoji of the severity on every line.
- **Email** over SMTP (`notify.email`) with STARTTLS (port 587), TLS (port 465) or in clear to a local relay. The message is plain text.
- **Email through Amazon SES** (`notify.ses`), with the SES API instead of SMTP. Same content as the SMTP email.

Messages have room limits (Discord, for example, 6,000 characters): when there are too many problems, the last lines of a site or the last sites are left out, and the message says to run `sudo wpatrol report` on the server, which shows the [full results](#full-results-of-the-scans) of that scan.

### Slack

Slack sends messages to a channel through an *incoming webhook* of a Slack app:

1. on [api.slack.com/apps](https://api.slack.com/apps) create an app ("From scratch") in your workspace;
2. in **Incoming Webhooks**, turn them on, then **Add New Webhook** and choose the channel;
3. copy the webhook URL into the configuration and try it with `sudo wpatrol notify test`.

```yaml
notify:
  slack:
    webhook_url: https://hooks.slack.com/services/...
```

One app can have a webhook for every server, so that a server can be cut off by removing only its webhook. Text taken from the sites (messages, paths, site names) is escaped: it cannot mention `@channel` or users, nor become a link.

### Telegram

wpatrol writes to Telegram through a bot of yours, in a private chat, a group or a channel:

1. in Telegram, write to [@BotFather](https://t.me/BotFather), send `/newbot` and choose a name: BotFather gives the **token** of the bot;
2. add the bot to the group, or as an administrator to the channel; for a private chat, send it `/start`;
3. find the **chat ID**: write a message in the group (or post in the channel), then on the server
   ```sh
   curl -s "https://api.telegram.org/bot<token>/getUpdates"
   ```
   and take the number after `"chat":{"id":` (negative for groups and channels). A public channel can be given as `@name` instead;
4. put both in the configuration and try them with `sudo wpatrol notify test`.

```yaml
notify:
  telegram:
    bot_token: "123456789:AA..."
    chat_id: "-1001234567890"
    # thread_id: 42   # in a group with topics: the topic (message_thread_id in getUpdates)
```

Messages are in HTML, with the emoji of the severity on every line, as there are no colored boxes; long reports are split into up to five messages. Text taken from the sites is escaped, so it cannot become formatting or links. The token gives control of the bot: it never appears in errors, and the configuration with it must be readable by root only.

### Amazon SES

```yaml
notify:
  ses:
    region: eu-south-1
    from: wpatrol@example.com      # identity verified in SES
    to: [you@example.com]
    # access_key_id: AKIA...       # only outside AWS: see below
    # secret_access_key: ...
```

- **On EC2 servers** no keys are needed in the file: attach to the instance an IAM role with the `ses:SendEmail` permission, and wpatrol uses it automatically.
- **Outside AWS** (for example a VPS of another provider), set `access_key_id` and `secret_access_key` of a dedicated IAM user with only the send permission. The `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` environment variables and root's `~/.aws/credentials` file work too.
- The sender must be an identity verified in SES (address or domain). While the SES account is in the **sandbox**, recipients must be verified too.

Minimal IAM policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "ses:SendEmail",
    "Resource": "arn:aws:ses:eu-south-1:<account-id>:identity/example.com"
  }]
}
```

SES can also be used over SMTP, with the `email` channel: host `email-smtp.<region>.amazonaws.com`, port 587 and the SMTP credentials generated in the SES console.

How it works:
- **Every problem is notified once.** wpatrol remembers what it sent in `/var/lib/wpatrol/state.json`, and later runs send only what is new, plus the number of problems resolved in the meantime. A problem stays the same when only the details change: one more known vulnerability in the same plugin, a dump that grew. It is notified again when it becomes **more severe** than ever before.
- **Nothing is lost if sending fails.** The state is saved only when every channel got the message, so the next run notifies the problems again.
- **Level and threshold.** The problems shown at the chosen [level](#levels) are notified. `notify.min_severity` (default `info`, no further filter) can exclude the less serious among them too. With `notify.report_unchecked` (on by default), checks that could not run are notified as well.
- **No false "resolved".** If a check fails on a site, for example because of a network error, the problems already notified for that check are not considered resolved.

### Full results of the scans

Every scan of the whole server, scheduled or by hand, saves its full results in `/var/log/wpatrol/reports/` (`~/.local/state/wpatrol/reports/` without root): every finding at every level, the checks that could not run, the paths not scanned. They are kept for **90 days** by default. `wpatrol report` shows them as `scan` would, without scanning again:

```sh
sudo wpatrol report                                 # the last scan
sudo wpatrol report --list                          # the scans kept, with their findings
sudo wpatrol report scan-2026-12-29T03-17-42        # an earlier scan
sudo wpatrol report --level max --severity high     # filters, as for scan
sudo wpatrol report --json
```

- One JSON file per scan, named after its start time, readable by root only (600, in a directory at 700): messages can contain logins and emails of administrators.
- `reports.dir` and `reports.max_age` change where and for how long:

  ```yaml
  reports:
    dir: /var/log/wpatrol/reports   # default
    max_age: 90d                    # default; 30d, 365d, 720h…; 0 saves none
  ```

  Reports older than `max_age` are removed at the end of every scan. A report takes from a few kB to a few hundred kB, depending on the number of sites and findings: with 35 sites and about 500 findings, two scans a day for 90 days take a few tens of MB.
- Partial scans (`--root`, `--exclude`, `--max-depth`) are not saved.
- A report that cannot be written is shown as an error, but it does not change the exit code of the scan.
- With systemd, the scan service can write to `/var/log/wpatrol` from 0.16.0 on: on servers where the schedule was installed earlier, run `sudo wpatrol schedule install` once. The same goes for a `reports.dir` or an events file set elsewhere: `schedule install` creates the directory and lets the service write there.

Events record what changes from one scan to the next; reports are the whole picture of every scan.

**Fields of a finding** in the JSON output and in the reports. All but the first line are left out when empty:

| Field | What it is |
|---|---|
| `severity`, `category`, `check`, `site`, `path`, `message` | The problem, as shown in a terminal |
| `id` | The identity of the problem, the same in every scan |
| `title` | What to do or what is wrong, in a few words, with no path and no address |
| `reason`, `fix` | Why it matters, and what to do |
| `command` | A command that fixes it, when there is an exact one (`chmod 640 …`) |
| `component`, `installed` | The software concerned (`plugin/<slug>`, `theme/<slug>`, `core/wordpress`) and its version |
| `fixed_in` | The version that fixes every known vulnerability; missing when one has no fix |
| `cve`, `cvss`, `url` | Of the most severe vulnerability: identifier, score, advisory |

Each site in `sites` has its `owner`, the system user of its files. Some texts contain names chosen by others (plugins, files): escape them before showing them in a page.

### Events and Wazuh

Notifications tell a person what changed. **Events** are the same information for a console like Wazuh, which correlates them with the other security events of the servers, and they are wpatrol's log too. They are turned on in the configuration:

```yaml
events:
  file: /var/log/wpatrol/events.json
  # syslog: true
```

At every scan wpatrol appends one JSON object per line to the file:

- `scan`: the summary of the scan (sites, problems by severity, checks that could not run, duration). If it stops arriving, wpatrol is not running;
- `finding.new` and `finding.resolved`: a problem that appears or goes away, with severity, category, check, site, path and message. `id` is the same in every event of a problem, and in the JSON output and the reports. A problem that becomes more severe is a `finding.new` again, with the same `id` and the original `first_seen`. The events of findings also have the `owner` of the site and the [fields](#full-results-of-the-scans) `title`, `reason`, `fix`, `command`, `url`, `component`, `installed`, `fixed_in`, `cve` and `cvss`, when they apply;
- `unchecked.new` and `unchecked.resolved`: a check that could not run on a site, or that works again.

```json
{"timestamp":"2026-11-12T03:17:42+01:00","app":"wpatrol","server":"web-01","version":"0.9.0","event":"finding.new","id":"3f1c9a5be07d42c68b1e90af","severity":"critical","category":"compromise","check":"uploads-php","site":"/home/acme/webapps/shop","site_name":"shop","path":"/home/acme/webapps/shop/wp-content/uploads/2026/11/x.php","message":"PHP file in uploads","first_seen":"2026-11-12T03:17:42+01:00"}
```

- **Every severity**, not only the notified ones: filter in the SIEM. Problems already known are not repeated, as for notifications, but independently of them: the state is in `events-state.json` in the state directory. A problem of a check that could not run is not considered resolved.
- **Rotation**: past 10 MB the file becomes `events.json.1` and a new one is started; 3 copies are kept. The file is readable by root only (600), because messages can contain logins and emails of administrators.
- **Partial scans** (`--root`, `--exclude`, `--max-depth`) write no events: they would resolve the problems of the sites not checked.
- If the file cannot be written, the scan exits with code 2 and the events are written at the next scan.
- **`syslog: true`** sends the same events to syslog (journald) with the tag `wpatrol`, at a priority that follows the severity (critical → `crit`, high → `err`, medium → `warning`, low → `notice`, the rest `info`). Useful if the SIEM already collects syslog or journald.

**With Wazuh**, on the agent of the server add the file to `/var/ossec/etc/ossec.conf`, in the JSON format that Wazuh reads without dedicated decoders:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/wpatrol/events.json</location>
</localfile>
```

On the manager, copy the example rules of [`contrib/wazuh/wpatrol_rules.xml`](contrib/wazuh/wpatrol_rules.xml) to `/var/ossec/etc/rules/`, then restart the manager. The rules give a level from the severity: critical 12 (from 12 Wazuh sends email by default), high 10, medium 7, low 4, resolved problems 3, checks that could not run 5. `wazuh-logtest` tries a line of the file before turning them on. Change IDs 100700-100709 if local rules use them already.

### Periodic summary and new versions

Besides new problems, `scan --notify` sends:
- **a summary per server**, weekly by default, with the first scan of the day set in `summary_day` (Monday). It holds the version of wpatrol, whether it is up to date, the number of sites checked, whether the scan is complete and the problems still open. In the channel it becomes an inventory of every server. **If the summary of a server does not arrive, wpatrol is no longer running there.** The first summary is sent at the first run, confirming that everything works.
- **a notice when a new version of wpatrol is out**, once per version, with the command to update.

```yaml
notify:
  update_check: true     # new version notice
  summary: weekly        # weekly, daily or off
  summary_day: monday
```

`sudo wpatrol scan --notify --summary` sends the summary now, for example to try it. The version check uses the same light request as `self-update` and never makes the scan fail; development builds skip it.

To check the configuration:

```sh
sudo wpatrol notify test    # sends a test message to every channel
```

If a Discord or Slack webhook or the Telegram API cannot be reached, the URL does not appear in errors, because it contains the access token.

### Heartbeat (dead man's switch)

The summary tells you that wpatrol stopped only when you notice that it did not arrive. A **heartbeat** makes a monitor tell you, within hours: after every scheduled scan wpatrol requests a URL of the monitor, and when the requests stop (server down, timer broken, wpatrol failing) the monitor raises the alert.

```yaml
heartbeat:
  url: https://kuma.example.com/api/push/TOKEN?status={status}&msg={message}&ping={duration_ms}
  # fail_url: ...   # where to report a failed scan, if the monitor has a separate URL
```

- **When.** After every `scan --notify` of the whole server, as the scheduled scans are; not after scans with `--root`, `--exclude` or `--max-depth`. Set the period of the monitor a little above the time between scans (with scans at 05:00 and 14:00, 16 hours).
- **Up or down.** Findings on the sites and checks that could not run are a scan that did its job: up. A scan that failed, notifications or events that could not be sent are down. A failure goes to `fail_url`; without it, to `url` if it holds `{status}`; otherwise nothing is sent and the monitor notices the missing heartbeat.
- **Placeholders** in both URLs: `{status}` (`up` or `down`), `{message}` (for example "12 site(s), 3 finding(s)", or the error) and `{duration_ms}` (duration of the scan).
- **Trying it.** `sudo wpatrol notify test` sends a heartbeat too; `wpatrol config check` shows where it goes.
- The URL lets anyone report for this server: keep the configuration readable by root only. It never appears in errors.

| Monitor | `url` | `fail_url` |
|---|---|---|
| Uptime Kuma (Push monitor) | `https://<kuma>/api/push/<token>?status={status}&msg={message}&ping={duration_ms}` | not needed |
| healthchecks.io | `https://hc-ping.com/<uuid>` | `https://hc-ping.com/<uuid>/fail` |
| Better Stack | the heartbeat URL it shows (`…/api/v1/heartbeat/<token>`) | the same URL followed by `/fail` |
| Cronitor | `https://cronitor.link/p/<key>/<monitor>?state=complete` | `https://cronitor.link/p/<key>/<monitor>?state=fail` |

Other services work the same way: copy the URL they give for the heartbeat.

## How installations are found

A directory is a WordPress core if it contains both `wp-includes/version.php` and `wp-settings.php`. From the core, wpatrol tells the layout from the files around it:

| Layout | How it is recognized |
|---|---|
| `classic` | `wp-content` inside the core directory; `wp-config.php` there or one directory above |
| `bedrock` | Core in a subdirectory (`web/wp`), content next to it (`web/app`), `config/application.php` in the project |
| `radicle` | Like Bedrock, but with `public/` as the web root and `roots/acorn` in `composer.json` (or `bedrock/application.php`) |
| `composer` | Any other layout with core and content in separate directories |

RunCloud's convention (`/home/<user>/webapps/<app>`) is recognized too: the name of the app becomes the name of the site.

For speed and safety the search does not enter `node_modules`, `vendor`, `.git` or the content directories (`plugins` + `themes`, hence `uploads` too), and does not follow symbolic links. The default maximum depth is 8 levels below every root (`--max-depth`).

## Development

### Requirements

Go (the minimum version is in `go.mod`). On macOS: `brew install go`. Releases are built and published by GitHub Actions.

### Main commands

```sh
make build        # builds ./bin/wpatrol for this system
make test         # runs the tests
make lint         # checks formatting (gofmt) and go vet
make build-linux  # builds the Linux binaries (amd64 and arm64) in ./bin

# Try discovery on a local directory
./bin/wpatrol sites --root ~/Sites
```

The readers of untrusted input (configuration files, `.env`, serialized PHP, plugin headers, the vulnerability feed, the signatures) have fuzz tests. `go test` runs their seed inputs; a weekly workflow fuzzes each one for five minutes. To fuzz one locally:

```sh
go test ./internal/wpdb -run '^$' -fuzz '^FuzzReadPHPConfig$' -fuzztime 1m
```

### Trying it on real WordPress installations

```sh
dev/fixtures.sh                      # downloads WordPress and prepares test sites in dev/sites
./bin/wpatrol scan --root dev/sites
```

The script creates one installation for every layout (classic, classic in Italian, RunCloud, Bedrock, Radicle) and a **deliberately compromised** one, with a modified core, foreign PHP files and a web shell in `uploads`. The "malware" is harmless text. Only `curl` and `tar` are needed: no web server or database, because wpatrol only reads files.

### Releases

Releases are built, signed and published by GitHub Actions when a maintainer pushes a `v*` tag on `main`:

```sh
git checkout main && git pull
git tag v1.2.3
git push origin v1.2.3
```

The `Release` workflow runs the tests, builds the Linux amd64 and arm64 binaries, signs `checksums.txt` with minisign and publishes the release with the installer. The release job uses the `release` environment: the signing key is one of its secrets, and the job starts only after a maintainer approves it. The public key (ID `0C0C2DF3C73B7A97`) is built into the binary (`internal/update/update.go`) and into the installer.

Whoever builds and signs their own releases can set another key and another repository at build time (`-ldflags "-X github.com/encodia/wpatrol/internal/update.PublicKey=... -X github.com/encodia/wpatrol/internal/update.Repository=..."`). To try locally without publishing:

```sh
MINISIGN_KEY_FILE=~/.minisign/wpatrol.key MINISIGN_PASSWORD=... goreleaser release --snapshot --clean
```

### Project layout

```
cmd/wpatrol/         entry point of the program (main)
internal/cli/        commands and options of the command line
internal/discovery/  search for installations and layout detection
internal/checks/     security checks run on every site (signatures.go: malware signatures)
internal/yara/       YARA rules in pure Go: reading, matching
internal/wpdb/       database credentials from the configuration, read-only connection
internal/admins/     administrators of a site, comparison with the approved reference
internal/dbscan/     code injected into the database, site addresses, active plugins, cron
internal/dbhealth/   database measures and their history
internal/outdated/   release status on wordpress.org, PHP versions of the sites
internal/vulns/      vulnerability feed, inventory of core, plugins and themes
internal/integrity/  official checksums of plugins and themes, references for premium and custom ones
internal/phpver/     version comparison as PHP's version_compare
internal/findings/   findings (severity, category, levels) and checks that could not run
internal/config/     reading and validation of the configuration file
internal/notify/     Discord, Slack, Telegram and email notifications, memory of what was sent
internal/events/     JSON events for SIEMs
internal/reports/    full results of the last scans, for wpatrol report
internal/schedule/   systemd timers and cron for the daily scan
internal/update/     self-update with minisign signature verification
internal/version/    version, commit and build date
tools/sign/          release signing (used by GoReleaser, not part of the binary)
contrib/wazuh/       example Wazuh rules
install.sh           installer published with every release
dev/                 development tools (test sites)
```

In Go the directories under `internal/` are packages usable only by this project. Tests sit next to the code, in `*_test.go` files, and build fake directory trees for every layout on the fly.

## Contributing

Issues and proposals are welcome; pull requests are not accepted for now. See [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities of wpatrol are reported privately: see [SECURITY.md](SECURITY.md).

## Privacy

wpatrol runs on your servers and sends data about the sites to nobody but you. Its only outgoing connections are:
- **api.wordpress.org** and **downloads.wordpress.org**: checksums of the core, plugins and themes, release information. Requests contain only versions and public names (slugs) of core, plugins and themes;
- **Wordfence Intelligence**, if you set the key: wpatrol downloads the whole feed and compares on the server, sending nothing about the sites;
- **GitHub**: checking for and downloading new versions;
- the **notification channels** you configure (Discord, Slack, Telegram, your SMTP server, Amazon SES), which receive the problems found;
- the **sites themselves**, only with the optional HTTP checks;
- the **heartbeat monitor**, if you configure one: it receives the status of the scan, the number of sites and findings and the duration, or the error.

The state (notified problems, approved references with the logins and emails of administrators, caches) stays in the state directory of the server, readable by root only.

## License and legal notes

wpatrol is distributed under the [Apache License 2.0](LICENSE). Copyright 2026 Encodia.

wpatrol is provided "as is", without warranties (see the license). It helps find problems, but it does not guarantee that a site is secure, nor that a site without findings is not compromised, and it does not replace backups, updates and human review.

WordPress is a registered trademark of the WordPress Foundation. wpatrol is not affiliated with, endorsed or sponsored by the WordPress Foundation, Automattic or WordPress.org. The other product names mentioned belong to their owners and are used only to describe compatibility.
