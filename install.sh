#!/bin/sh
# wpatrol installer.
#
#   curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh
#   curl -fsSL .../install.sh | sudo sh -s -- --timezone Europe/Rome
#
# Without sudo (servers where root is not available), the same command
# without "sudo" installs wpatrol for the current user: binary in
# ~/.local/bin, configuration in ~/.config/wpatrol, state in
# ~/.local/state/wpatrol, daily scan in the user's crontab. Only the files
# the user can read are checked.
#
# Options:
#   --version vX.Y.Z    install a specific release (default: the latest)
#   --times HH:MM,...   daily scan times (default: 05:00,14:00)
#   --timezone ZONE     time zone of the scan times, e.g. Europe/Rome
#                       (default: the server's)
#   --no-schedule       do not install the daily scan
#   --uninstall         remove wpatrol and its schedule (keeps configuration and state)
#   --purge             with --uninstall, also remove the configuration, the state and the events
#
# What it does: downloads the binary for this architecture, checks it against
# the published SHA-256 checksums (and their minisign signature when the
# minisign command is available), installs it in /usr/local/bin, creates
# /etc/wpatrol/config.yaml if missing and installs the daily scan (as a
# user: the directories above).
set -eu

REPO="encodia/wpatrol"
BASE_URL="${WPATROL_BASE_URL:-https://github.com/$REPO/releases}"
PUBLIC_KEY="RWSXejvH8y0MDLwMms3qgy74abIGkhYX48eFJ3vnpaR8aBQYEDeqMHuL"
if [ "$(id -u)" -eq 0 ]; then
	USER_MODE=0
	BIN_DIR="${WPATROL_BIN_DIR:-/usr/local/bin}"
	CONFIG_DIR="/etc/wpatrol"
	STATE_DIR="/var/lib/wpatrol"
	LOG_DIR="/var/log/wpatrol"
else
	USER_MODE=1
	[ -n "${HOME:-}" ] && [ -d "$HOME" ] || { printf 'wpatrol installer: HOME is not set\n' >&2; exit 1; }
	BIN_DIR="${WPATROL_BIN_DIR:-$HOME/.local/bin}"
	CONFIG_DIR="$HOME/.config/wpatrol"
	STATE_DIR="$HOME/.local/state/wpatrol"
	LOG_DIR="" # events go to the state directory
fi

VERSION=""
TIMES=""
TIMEZONE=""
SCHEDULE=1
UNINSTALL=0
PURGE=0

say() { printf '%s\n' "$*"; }
die() { printf 'wpatrol installer: %s\n' "$*" >&2; exit 1; }

usage() {
	sed -n '2,26p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version) VERSION="${2:?--version needs a value}"; shift 2 ;;
	--version=*) VERSION="${1#*=}"; shift ;;
	--times) TIMES="${2:?--times needs a value}"; shift 2 ;;
	--times=*) TIMES="${1#*=}"; shift ;;
	--timezone) TIMEZONE="${2:?--timezone needs a value}"; shift 2 ;;
	--timezone=*) TIMEZONE="${1#*=}"; shift ;;
	--no-schedule) SCHEDULE=0; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	--purge) PURGE=1; shift ;;
	-h | --help) usage 0 ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

[ "$(uname -s)" = "Linux" ] || die "only Linux is supported"

BIN="$BIN_DIR/wpatrol"

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" -eq 1 ]; then
	if [ -x "$BIN" ]; then
		"$BIN" schedule remove || say "warning: could not remove the schedule"
	fi
	# Also done here: the binary may be missing, or older than the
	# overrides (systemctl edit) and the failed state it now cleans up.
	if [ "$USER_MODE" -eq 0 ]; then
		UNITS=/etc/systemd/system
		if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
			systemctl disable --now wpatrol.timer wpatrol-feed.timer wpatrol-update.timer >/dev/null 2>&1 || true
			systemctl stop wpatrol.service wpatrol-feed.service wpatrol-update.service >/dev/null 2>&1 || true
		fi
		for u in wpatrol.service wpatrol.timer wpatrol-feed.service wpatrol-feed.timer wpatrol-update.service wpatrol-update.timer; do
			rm -rf "${UNITS:?}/$u" "${UNITS:?}/$u.d"
		done
		rm -f /etc/cron.d/wpatrol
		if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
			systemctl daemon-reload || true
			systemctl reset-failed wpatrol.service wpatrol.timer wpatrol-feed.service wpatrol-feed.timer wpatrol-update.service wpatrol-update.timer >/dev/null 2>&1 || true
		fi
	elif command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q '^# BEGIN wpatrol'; then
		crontab -l | sed '/^# BEGIN wpatrol/,/^# END wpatrol/d' | crontab - || say "warning: could not remove the crontab entries"
	fi
	rm -f "$BIN" "$BIN.prev" "$BIN.new"
	say "wpatrol removed from $BIN_DIR."
	if [ "$PURGE" -eq 1 ]; then
		rm -rf "$CONFIG_DIR" "$STATE_DIR"
		[ -n "$LOG_DIR" ] && rm -rf "$LOG_DIR"
		say "Configuration, state and events removed."
	else
		say "Configuration ($CONFIG_DIR) and state ($STATE_DIR) kept; use --purge to remove them."
	fi
	exit 0
fi

# ---------------------------------------------------------------- download
case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "unsupported architecture: $(uname -m) (supported: x86_64, aarch64)" ;;
esac
ASSET="wpatrol_linux_$ARCH"

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -q -O "$2" "$1"; }
else
	die "curl or wget is required"
fi

if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
elif command -v openssl >/dev/null 2>&1; then
	sha256() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
else
	die "sha256sum, shasum or openssl is required to verify the download"
fi

if [ -n "$VERSION" ]; then
	case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac
	URL="$BASE_URL/download/$VERSION"
else
	URL="$BASE_URL/latest/download"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ "$USER_MODE" -eq 1 ]; then
	say "Not running as root: installing wpatrol for user $(id -un) only (use sudo for a system-wide install)."
fi
say "Downloading wpatrol ${VERSION:-(latest)} for linux/$ARCH..."
fetch "$URL/checksums.txt" "$TMP/checksums.txt" || die "cannot download $URL/checksums.txt"
fetch "$URL/$ASSET" "$TMP/wpatrol" || die "cannot download $URL/$ASSET"

if command -v minisign >/dev/null 2>&1; then
	fetch "$URL/checksums.txt.minisig" "$TMP/checksums.txt.minisig" || die "cannot download the signature"
	minisign -Vqm "$TMP/checksums.txt" -x "$TMP/checksums.txt.minisig" -P "$PUBLIC_KEY" ||
		die "invalid signature on checksums.txt: refusing to install"
	say "Signature verified."
fi

WANT="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f { print $1 }' "$TMP/checksums.txt")"
[ -n "$WANT" ] || die "checksums.txt has no entry for $ASSET"
GOT="$(sha256 "$TMP/wpatrol")"
[ "$WANT" = "$GOT" ] || die "checksum mismatch for $ASSET: the download is corrupt or has been tampered with"
say "Checksum verified."

# ---------------------------------------------------------------- install
mkdir -p "$BIN_DIR"
if [ -f "$BIN" ]; then
	cp -p "$BIN" "$BIN.prev"
fi
# Copy next to the destination, then rename: the command is never half-written.
cp "$TMP/wpatrol" "$BIN.new"
chmod 755 "$BIN.new"
mv -f "$BIN.new" "$BIN"
# Checked here rather than in $TMP, which may be mounted noexec.
if ! VERSION_LINE="$("$BIN" version 2>/dev/null)"; then
	[ -f "$BIN.prev" ] && mv -f "$BIN.prev" "$BIN"
	die "the downloaded binary does not run on this system (previous version restored)"
fi
say "Installed $VERSION_LINE."

if [ ! -f "$CONFIG_DIR/config.yaml" ]; then
	mkdir -p "$CONFIG_DIR"
	chmod 700 "$CONFIG_DIR"
	(umask 077 && "$BIN" config example >"$CONFIG_DIR/config.yaml")
	say "Created $CONFIG_DIR/config.yaml: add your notification channels there."
	NEW_CONFIG=1
else
	say "Keeping the existing $CONFIG_DIR/config.yaml."
	NEW_CONFIG=0
fi
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

# How to call wpatrol in the next steps.
CMD="wpatrol"
if [ "$USER_MODE" -eq 1 ]; then
	case ":$PATH:" in
	*":$BIN_DIR:"*) ;;
	*) CMD="$BIN" ;;
	esac
fi

if [ "$SCHEDULE" -eq 1 ]; then
	set -- schedule install
	[ -n "$TIMES" ] && set -- "$@" --times "$TIMES"
	[ -n "$TIMEZONE" ] && set -- "$@" --timezone "$TIMEZONE"
	"$BIN" "$@" || die "could not install the daily scan (rerun with --no-schedule to skip it)"
fi

say ""
say "Next steps:"
if [ "$NEW_CONFIG" -eq 1 ]; then
	say "  1. edit $CONFIG_DIR/config.yaml (Discord, Slack or Telegram, email or SES)"
	say "  2. $CMD notify test      # check the notifications"
	say "  3. $CMD scan             # first scan, results on screen"
else
	say "  $CMD config check        # the configuration is still valid"
	say "  $CMD scan                # scan now"
fi
say "Update later with: $CMD self-update"
if [ "$USER_MODE" -eq 1 ]; then
	if [ "$CMD" != "wpatrol" ]; then
		say ""
		say "$BIN_DIR is not in your PATH: to type just \"wpatrol\", add this line to ~/.zshrc (or ~/.profile):"
		say "  export PATH=\"$BIN_DIR:\$PATH\""
	fi
	say ""
	say "Note: without root only the files of user $(id -un) can be read; the sites searched are in $HOME."
fi
