#!/bin/sh
# Installs the tlswatch server on Linux with systemd, and upgrades it when
# it is already installed. Published with every release:
#
#   curl -fsSL https://github.com/sjoerd305/tlswatch/releases/latest/download/install.sh | sudo sh
#   ... | sudo sh -s -- --version vX.Y.Z     a fixed release instead of the newest
#   ... | sudo sh -s -- --admin-email ADDR   also create the first admin (first install)
#   ... | sudo sh -s -- --uninstall          remove the service and the binary, keep the data
#   ... | sudo sh -s -- --purge              remove the data, the env file and the user too
#
# It changes nothing outside /usr/local/bin/tlswatch, /var/lib/tlswatch,
# /etc/tlswatch.env, /etc/systemd/system/tlswatch.service and the system
# user tlswatch. Running it again upgrades: it stops the service, backs up
# the database, swaps the binary and starts it, and goes back to the old
# binary and that backup when the new version does not become healthy.
# To read it before running it:
#   curl -fsSL https://github.com/sjoerd305/tlswatch/releases/latest/download/install.sh | less
set -eu

RELEASES="${TLSWATCH_RELEASES_URL:-https://github.com/sjoerd305/tlswatch/releases}" # for the tests only
ROOT="${TLSWATCH_INSTALL_ROOT:-}"                                                     # for the tests only; empty installs into /
BIN=/usr/local/bin/tlswatch
DATA=/var/lib/tlswatch
ENVFILE=/etc/tlswatch.env
UNIT=/etc/systemd/system/tlswatch.service
SVC_USER=tlswatch
# The oldest release this script installs: the oldest a node accepts
# (MinRelease in internal/node/release.go).
MIN_RELEASE=v0.1.6
DOCS=https://github.com/sjoerd305/tlswatch/blob/main/docs/operations.md

# The public half of the key that signs every release's SHA256SUMS, the
# same as internal/node/release.go.
release_key() {
	cat <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA+2pBEFsEycuoI0P3GkztDj9C2F3JgI0BjoGT64Ailqs=
-----END PUBLIC KEY-----
EOF
}

step() { printf '\n==> %s\n' "$*"; }
die() {
	printf '\ntlswatch: %s\n' "$*" >&2
	exit 1
}
usage() {
	cat <<'EOF'
Installs or upgrades the tlswatch server with systemd.

  --version vX.Y.Z      install this release instead of the newest
  --admin-email ADDR    on a first install, create this admin and write a
                        one-time password link to /var/lib/tlswatch
  --uninstall           remove the service and the binary; keep the data
  --purge               also remove /var/lib/tlswatch, /etc/tlswatch.env
                        and the user tlswatch
EOF
}

is_release() { printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; }

# older A B: release A (vX.Y.Z) is older than release B.
older() {
	awk -v a="${1#v}" -v b="${2#v}" 'BEGIN {
		split(a, x, "."); split(b, y, ".")
		for (i = 1; i <= 3; i++) {
			if (x[i] + 0 < y[i] + 0) exit 0
			if (x[i] + 0 > y[i] + 0) exit 1
		}
		exit 1
	}'
}

VERSION=
ADMIN_EMAIL=
ACTION=install
while [ $# -gt 0 ]; do
	case "$1" in
	--version)
		[ $# -ge 2 ] || die "--version needs a release, such as $MIN_RELEASE"
		VERSION=$2
		shift 2
		;;
	--version=*)
		VERSION=${1#*=}
		shift
		;;
	--admin-email)
		[ $# -ge 2 ] || die "--admin-email needs an e-mail address"
		ADMIN_EMAIL=$2
		shift 2
		;;
	--admin-email=*)
		ADMIN_EMAIL=${1#*=}
		shift
		;;
	--uninstall)
		ACTION=uninstall
		shift
		;;
	--purge)
		ACTION=purge
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown option $1 (--help lists the options)" ;;
	esac
done
if [ -n "$VERSION" ] && ! is_release "$VERSION"; then
	die "--version takes a release tag such as $MIN_RELEASE, not $VERSION"
fi
case "$ADMIN_EMAIL" in
-*) die "--admin-email needs an e-mail address, not $ADMIN_EMAIL" ;;
esac

[ "$(id -u)" = 0 ] || die "this must run as root. Put sudo before sh, not before curl:

    curl -fsSL $RELEASES/latest/download/install.sh | sudo sh
"

if [ "$ACTION" != install ]; then
	step "Stopping the service tlswatch"
	if command -v systemctl >/dev/null 2>&1; then
		systemctl disable --now tlswatch.service 2>/dev/null || true
	fi
	if [ -e "$ROOT$UNIT" ]; then
		rm -f "$ROOT$UNIT"
		echo "removed $UNIT"
	fi
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload 2>/dev/null || true
	fi
	step "Removing the files"
	# A link here belongs to an old node install, not to this script.
	if [ -f "$ROOT$BIN" ] && [ ! -L "$ROOT$BIN" ]; then
		rm -f "$ROOT$BIN" "$ROOT$BIN.prev" "$ROOT$BIN.new"
		echo "removed $BIN"
	fi
	if [ "$ACTION" = uninstall ]; then
		echo
		echo "tlswatch is removed; $DATA and $ENVFILE are kept. --purge removes them and the user $SVC_USER."
		exit 0
	fi
	for p in "$DATA" "$ENVFILE"; do
		if [ -e "$ROOT$p" ]; then
			rm -rf "$ROOT$p"
			echo "removed $p"
		fi
	done
	if id "$SVC_USER" >/dev/null 2>&1; then
		if command -v userdel >/dev/null 2>&1; then
			userdel "$SVC_USER"
		else
			deluser "$SVC_USER"
		fi
		echo "removed the user $SVC_USER"
	fi
	echo
	echo "tlswatch is removed with its data."
	exit 0
fi

step "Checking this machine"
case "$(uname -s)" in
Linux) ;;
*) die "this script installs on Linux; on $(uname -s), follow the steps under Without Docker in $DOCS" ;;
esac
command -v systemctl >/dev/null 2>&1 || die "systemd is needed; without it, follow the steps under Without Docker in $DOCS"
command -v runuser >/dev/null 2>&1 || die "runuser (util-linux) is needed to run tlswatch commands as the user $SVC_USER"
case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
armv7l) ARCH=arm ;;
armv6l) die "tlswatch needs ARMv7 or newer; this machine is $(uname -m)" ;;
*) die "tlswatch runs on amd64, arm64 and armv7, not on $(uname -m)" ;;
esac
if command -v curl >/dev/null 2>&1; then
	FETCH=curl
elif command -v wget >/dev/null 2>&1; then
	FETCH=wget
else
	die "curl or wget is needed"
fi
if command -v sha256sum >/dev/null 2>&1; then
	SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	SHA="shasum -a 256"
else
	die "sha256sum is needed to verify the download"
fi
echo "Linux $ARCH with $FETCH and systemd"

fetch() {
	if [ "$FETCH" = curl ]; then
		curl -fsSL --retry 3 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

# verify_signature checks SHA256SUMS against the release key with
# OpenSSL 3 or newer. It fails when there is no such openssl, and stops
# the script when the signature does not check.
verify_signature() {
	command -v openssl >/dev/null 2>&1 || return 1
	case "$(openssl version 2>/dev/null || true)" in
	"OpenSSL "[3-9].* | "OpenSSL "[1-9][0-9]*) ;;
	*) return 1 ;;
	esac
	hex=$(tr -d ' \r\n' <"$TMP/SHA256SUMS.sig")
	printf '%s\n' "$hex" | grep -Eq '^[0-9a-fA-F]{128}$' || die "SHA256SUMS.sig is not a signature; nothing was installed"
	release_key >"$TMP/release.pem"
	# The signature is hex; openssl wants its 64 bytes.
	printf '%b' "$(printf '%s' "$hex" | awk '{
		h = "0123456789abcdef"; s = tolower($0)
		for (i = 1; i < length(s); i += 2)
			printf "\\0%03o", (index(h, substr(s, i, 1)) - 1) * 16 + index(h, substr(s, i + 1, 1)) - 1
	}')" >"$TMP/SHA256SUMS.sig.bin"
	openssl pkeyutl -verify -pubin -inkey "$TMP/release.pem" -rawin \
		-in "$TMP/SHA256SUMS" -sigfile "$TMP/SHA256SUMS.sig.bin" >/dev/null 2>&1 ||
		die "SHA256SUMS is not signed by the tlswatch release key; nothing was installed"
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -n "$VERSION" ]; then
	DL="$RELEASES/download/$VERSION"
	step "Downloading tlswatch $VERSION for linux/$ARCH"
else
	DL="$RELEASES/latest/download"
	step "Downloading the newest tlswatch for linux/$ARCH"
fi
if ! fetch "$DL/SHA256SUMS" "$TMP/SHA256SUMS"; then
	[ -z "$VERSION" ] || die "the download of $DL/SHA256SUMS failed; is $VERSION a release of tlswatch, and can this machine reach GitHub?"
	die "the download of $DL/SHA256SUMS failed; can this machine reach GitHub?"
fi
fetch "$DL/SHA256SUMS.sig" "$TMP/SHA256SUMS.sig" || die "the download of $DL/SHA256SUMS.sig failed"
if verify_signature; then
	SIGNED="signed by the release key"
else
	SIGNED="not checked against the release key: that needs OpenSSL 3 or newer"
fi
LINE=$(sed -n "s/^\([0-9a-fA-F]\{64\}\) [ *]\{1,2\}\(tlswatch-v[0-9]*\.[0-9]*\.[0-9]*-linux-$ARCH\)\$/\1 \2/p" "$TMP/SHA256SUMS" | head -n 1)
[ -n "$LINE" ] || die "the release lists no tlswatch binary for linux/$ARCH"
WANT=$(echo "$LINE" | awk '{ print tolower($1) }')
ASSET=$(echo "$LINE" | awk '{ print $2 }')
FOUND=${ASSET#tlswatch-}
FOUND=${FOUND%-linux-"$ARCH"}
[ -z "$VERSION" ] || [ "$FOUND" = "$VERSION" ] || die "the release $VERSION lists $ASSET"
VERSION=$FOUND
! older "$VERSION" "$MIN_RELEASE" || die "this script installs $MIN_RELEASE and newer, not $VERSION"

UPGRADE=0
[ ! -e "$ROOT$UNIT" ] || UPGRADE=1
INSTALLED=
if [ -f "$ROOT$BIN" ] && [ ! -L "$ROOT$BIN" ]; then
	INSTALLED=$("$ROOT$BIN" version 2>/dev/null | awk 'NR == 1 { print $2 }') || INSTALLED=
fi
if [ "$UPGRADE" = 1 ] && is_release "$INSTALLED"; then
	if [ "$INSTALLED" = "$VERSION" ]; then
		echo
		echo "tlswatch $VERSION is installed already; nothing to do."
		exit 0
	fi
	if older "$VERSION" "$INSTALLED"; then
		die "tlswatch $INSTALLED is installed, which is newer than $VERSION. Going back is not possible this way, because an older tlswatch refuses the database of a newer one; restore a backup with the old version instead (Upgrading in $DOCS)."
	fi
fi

fetch "$DL/$ASSET" "$TMP/tlswatch" || die "the download of $DL/$ASSET failed"
GOT=$($SHA "$TMP/tlswatch" | awk '{ print $1 }')
[ "$GOT" = "$WANT" ] || die "the download is corrupt: SHA-256 $GOT, expected $WANT"
echo "$ASSET: SHA-256 verified; SHA256SUMS $SIGNED"

step "Setting up the user $SVC_USER, $DATA and $ENVFILE"
if ! id "$SVC_USER" >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
	else
		adduser --system --group --home "$DATA" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
	fi
	echo "created the system user $SVC_USER"
fi
OWNER="$SVC_USER:$(id -gn "$SVC_USER")"
umask 022
mkdir -p "$ROOT$DATA" "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system"
chmod 0700 "$ROOT$DATA"
chown -R "$OWNER" "$ROOT$DATA"
# The env file is the operator's once written: an upgrade leaves its
# contents alone. It may hold secrets such as TLSWATCH_METRICS_TOKEN, so it
# is root:<service group> 0640: systemd reads it as root, and the service's
# user can still load it for the tlswatch commands.
if [ ! -e "$ROOT$ENVFILE" ]; then
	(
		umask 077
		cat >"$ROOT$ENVFILE"
	) <<EOF
# tlswatch server, written by the install script. Settings are made in the
# web UI; a variable here overrides its setting and shows it read-only there.
# Restart after a change: systemctl restart tlswatch
TLSWATCH_DB=$DATA/tlswatch.db
# 0.0.0.0:8080 when the reverse proxy runs on another host.
#TLSWATCH_LISTEN=127.0.0.1:8080
#TLSWATCH_SECRET_KEY_FILE=$DATA/secret.key
#TLSWATCH_LOG_JSON=true
#TLSWATCH_DEBUG=false
#TLSWATCH_BASE_URL=https://tlswatch.example.org
#TLSWATCH_BEHIND_PROXY=false
#TLSWATCH_TRUSTED_PROXIES=
#TLSWATCH_ALLOW_LOCAL=false
#TLSWATCH_PUBLIC_DISCOVERY=false
#TLSWATCH_SERVER_DISCOVERY=true
#TLSWATCH_METRICS=false
#TLSWATCH_METRICS_TOKEN=
#TLSWATCH_UPDATE_CHECK=true
#TLSWATCH_WORKERS=8
#TLSWATCH_RETENTION_DAYS=180
EOF
	chown "root:${OWNER#*:}" "$ROOT$ENVFILE"
	chmod 0640 "$ROOT$ENVFILE"
	echo "wrote $ENVFILE"
else
	echo "kept $ENVFILE"
	# Earlier versions of this script left it readable by every user.
	if [ -n "$(find "$ROOT$ENVFILE" -prune -perm /007)" ]; then
		chown "root:${OWNER#*:}" "$ROOT$ENVFILE"
		chmod 0640 "$ROOT$ENVFILE"
		echo "$ENVFILE was readable by every user; it is now root:${OWNER#*:} 0640"
	fi
fi
set -a
# shellcheck disable=SC1090
. "$ROOT$ENVFILE"
set +a
DB=${TLSWATCH_DB:-}
case "$DB" in
/*) ;;
*) die "$ENVFILE must set TLSWATCH_DB to an absolute path" ;;
esac

# cli runs a tlswatch command as the service's user with the env file
# loaded, so the files it makes belong to that user.
cli() { runuser -u "$SVC_USER" -- "$ROOT$BIN" "$@"; }

healthy() {
	i=0
	while [ "$i" -lt 60 ]; do
		if cli healthcheck >/dev/null 2>&1; then
			return 0
		fi
		i=$((i + 1))
		sleep 2
	done
	return 1
}

BACKUP=
if [ "$UPGRADE" = 1 ]; then
	step "Stopping tlswatch ${INSTALLED:-(unknown version)} and backing up the database"
	systemctl stop tlswatch.service
	if [ -e "$ROOT$DB" ]; then
		BACKUP="$(dirname "$DB")/before-$VERSION.db"
		[ ! -e "$ROOT$BACKUP" ] || BACKUP="$(dirname "$DB")/before-$VERSION-$(date -u +%Y%m%dT%H%M%SZ).db"
		if ! cli backup "$BACKUP"; then
			systemctl start tlswatch.service || true
			die "the backup failed, so nothing was changed and the old version is started again"
		fi
	fi
fi

step "Installing tlswatch $VERSION as $BIN"
install -m 0755 "$TMP/tlswatch" "$ROOT$BIN.new"
if [ "$UPGRADE" = 1 ] && [ -f "$ROOT$BIN" ] && [ ! -L "$ROOT$BIN" ]; then
	cp -p "$ROOT$BIN" "$ROOT$BIN.prev"
fi
[ ! -L "$ROOT$BIN" ] || rm -f "$ROOT$BIN"
mv -f "$ROOT$BIN.new" "$ROOT$BIN"
# The same unit is in the repository as scripts/tlswatch.service; a test
# keeps the two identical. Change it with a drop-in (systemctl edit
# tlswatch), since the script writes it again on every upgrade.
cat >"$ROOT$UNIT" <<'EOF'
[Unit]
Description=tlswatch TLS certificate and SSH host key monitor
Documentation=https://github.com/sjoerd305/tlswatch/blob/main/docs/operations.md
After=network-online.target
Wants=network-online.target

[Service]
User=tlswatch
Group=tlswatch
EnvironmentFile=/etc/tlswatch.env
ExecStart=/usr/local/bin/tlswatch serve
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
ReadWritePaths=/var/lib/tlswatch

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable tlswatch.service

LINK=
if [ -n "$ADMIN_EMAIL" ]; then
	if [ "$UPGRADE" = 1 ]; then
		echo "--admin-email is for a first install; add people under Settings › Users"
	else
		LINK="$DATA/admin-link"
		[ ! -e "$ROOT$LINK" ] || LINK="$DATA/admin-link-$(date -u +%Y%m%dT%H%M%SZ)"
		cli create-admin -email "$ADMIN_EMAIL" -out "$LINK" || die "the admin could not be created; tlswatch is installed but not started. Start it with systemctl start tlswatch and create the admin on the setup screen."
	fi
fi

step "Starting tlswatch $VERSION"
systemctl start tlswatch.service
if ! healthy; then
	if [ "$UPGRADE" = 1 ] && [ -e "$ROOT$BIN.prev" ]; then
		step "tlswatch $VERSION did not become healthy; going back to ${INSTALLED:-the previous binary}"
		systemctl stop tlswatch.service || true
		mv -f "$ROOT$BIN.prev" "$ROOT$BIN"
		# The new version migrated the database at start, and an older
		# one refuses a newer schema: the backup goes back too.
		# The directory belongs to the service user, who could have put a
		# symbolic link at any name in it, so the restore runs as that
		# user and never as root.
		if [ -n "$BACKUP" ]; then
			# shellcheck disable=SC2016
			runuser -u "$SVC_USER" -- sh -c 'umask 077 && rm -f "$2.restore" && cp "$1" "$2.restore" && mv -f "$2.restore" "$2" && rm -f "$2-wal" "$2-shm"' sh "$ROOT$BACKUP" "$ROOT$DB" ||
				die "tlswatch $VERSION did not answer its health check, and the database could not be restored from $BACKUP; ${INSTALLED:-the previous version} is back in place but not started. See journalctl -u tlswatch."
			echo "restored the database from $BACKUP"
		fi
		systemctl start tlswatch.service || true
		if healthy; then
			die "tlswatch $VERSION did not answer its health check within two minutes, so ${INSTALLED:-the previous version} runs again, on the database from before the upgrade. Why $VERSION failed is in its log: journalctl -u tlswatch"
		fi
		die "tlswatch $VERSION did not answer its health check, and ${INSTALLED:-the previous version} did not come back either; see journalctl -u tlswatch. The backup from before the upgrade is ${BACKUP:-missing: there was no database}."
	fi
	die "tlswatch $VERSION did not answer its health check within two minutes; see journalctl -u tlswatch"
fi
rm -f "$ROOT$BIN.prev"

echo
if [ "$UPGRADE" = 1 ]; then
	echo "tlswatch is upgraded from ${INSTALLED:-the previous version} to $VERSION.${BACKUP:+ The database from before is in $BACKUP.}"
	exit 0
fi
echo "tlswatch $VERSION runs and listens on ${TLSWATCH_LISTEN:-127.0.0.1:8080}; data in $DATA, settings in $ENVFILE."
if [ -n "$LINK" ]; then
	echo "The admin $ADMIN_EMAIL is created; the one-time password link is in $LINK (sudo cat $LINK, and delete the file after use)."
else
	echo "Open it and create the first admin on the setup screen now, before others can reach the port."
fi
echo "To reach it from other machines, put a reverse proxy with TLS in front, then set Behind a reverse proxy and Trusted proxies under Settings › General: $DOCS#api-access-and-reverse-proxy"
