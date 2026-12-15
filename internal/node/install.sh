#!/bin/sh
# Installs a tlswatch probe node. Served by @SERVER@ for one install token,
# which is valid for an hour and spent by this script. It changes nothing
# outside /var/lib/tlswatch-node, /etc/tlswatch-node.env, /etc/systemd/system/tlswatch-node.service and
# the system user tlswatch-node. To read it before running it:
#   printf 'Authorization: Bearer %s\n' <token> | curl -fsSL -H @- @SERVER@/agent/v1/install | less
# The token is never on a command line, where any user of this machine
# could read it in the process list: curl reads it from its standard input
# and wget from a file only root can read.
set -eu

SERVER=@SERVER_Q@
TOKEN=@TOKEN_Q@
ROOT="${TLSWATCH_INSTALL_ROOT:-}" # for the tests only; empty installs into /
DATA=/var/lib/tlswatch-node
ENVFILE=/etc/tlswatch-node.env
UNIT=/etc/systemd/system/tlswatch-node.service
NODE_USER=tlswatch-node

step() { printf '\n==> %s\n' "$*"; }
die() { printf '\ntlswatch: %s\n' "$*" >&2; exit 1; }
untrusted() {
	die "this machine does not trust the certificate of $SERVER. A server on a private CA needs that CA in the trust store of this host (on Debian and Ubuntu: copy it to /usr/local/share/ca-certificates and run update-ca-certificates), then run the command again."
}

step "Checking this machine"
[ "$(id -u)" = 0 ] || die "this must run as root. Put sudo before sh, not before curl:

    printf 'Authorization: Bearer %s\\n' $TOKEN | curl -fsSL -H @- $SERVER/agent/v1/install | sudo sh
"
if command -v curl >/dev/null 2>&1; then
	FETCH=curl
elif command -v wget >/dev/null 2>&1 && wget --help 2>&1 | grep -q -e --config; then
	FETCH=wget
else
	die "curl or GNU wget is needed"
fi
command -v systemctl >/dev/null 2>&1 || die "systemd is needed; use the Docker or manual command from the Add node screen instead"
case "$(uname -s)" in
Linux) OS=linux ;;
*) die "this script installs on Linux; use the manual command from the Add node screen on $(uname -s)" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
armv7l) ARCH=arm ;;
armv6l) die "tlswatch nodes need ARMv7 or newer; this machine is $(uname -m)" ;;
*) die "tlswatch nodes run on amd64, arm64 and armv7, not on $(uname -m)" ;;
esac
if command -v sha256sum >/dev/null 2>&1; then
	SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	SHA="shasum -a 256"
else
	die "sha256sum is needed to verify the download"
fi
echo "Linux $ARCH with $FETCH and systemd"

step "Downloading tlswatch for $OS/$ARCH from $SERVER"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
URL="$SERVER/agent/v1/download/$OS/$ARCH"
status=0
if [ "$FETCH" = curl ]; then
	# curl drops the header when it follows a redirect to another host.
	printf 'Authorization: Bearer %s\n' "$TOKEN" |
		curl -fsSL -H @- -D "$TMP/headers" -o "$TMP/tlswatch" "$URL" || status=$?
	[ "$status" != 60 ] || untrusted
else
	# wget would send the header to the host of a redirect too, so the
	# redirect to the release on GitHub is followed without it.
	(umask 077 && printf 'header = Authorization: Bearer %s\n' "$TOKEN" >"$TMP/wgetrc")
	wget -q -S --max-redirect=0 --config="$TMP/wgetrc" -O "$TMP/tlswatch" "$URL" 2>"$TMP/headers" || status=$?
	[ "$status" != 5 ] || untrusted
	LOCATION=$(tr -d '\r' <"$TMP/headers" | awk 'tolower($1) == "location:" { print $2 }' | head -n 1)
	if [ "$status" = 8 ] && [ -n "$LOCATION" ]; then
		status=0
		wget -q -O "$TMP/tlswatch" "$LOCATION" || status=$?
	fi
fi
[ "$status" = 0 ] || die "the download failed ($FETCH exit status $status). A platform other than the server's own is fetched from GitHub, which this machine must then reach."
WANT=$(tr -d '\r' <"$TMP/headers" | awk 'tolower($1) == "x-tlswatch-sha256:" { print tolower($2) }' | head -n 1)
[ -n "$WANT" ] || die "the server sent no checksum with the binary"
GOT=$($SHA "$TMP/tlswatch" | awk '{ print $1 }')
[ "$GOT" = "$WANT" ] || die "the download is corrupt: SHA-256 $GOT, expected $WANT"
echo "SHA-256 $GOT verified"

step "Installing into $DATA"
if ! id "$NODE_USER" >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$NODE_USER"
	else
		adduser --system --group --home "$DATA" --no-create-home --shell /usr/sbin/nologin "$NODE_USER"
	fi
	echo "created the system user $NODE_USER"
fi
# Stopped whatever its state: a node waiting to be restarted does not
# count as active, and systemd would start it again during the install.
if systemctl is-active --quiet tlswatch-node.service 2>/dev/null; then
	echo "stopping the running node"
fi
systemctl stop tlswatch-node.service 2>/dev/null || true
# An earlier install left the data directory to the node's user, who may
# have put links in it. Root takes it back before writing into it, and
# hands it over again only after the enrolment.
[ ! -L "$ROOT$DATA" ] || die "$DATA is a symbolic link; remove it and run the command again"
mkdir -p "$ROOT$DATA" "$ROOT/etc/systemd/system"
chown -hR 0:0 "$ROOT$DATA"
chmod 0700 "$ROOT$DATA"
rm -rf "$ROOT$DATA/bin"
rm -f "$ROOT$DATA/credential.new" "$ROOT$DATA/update.json" "$ROOT$DATA/update-failed.json"
mkdir "$ROOT$DATA/bin"
# The binary belongs to the node's user, so the node can update itself.
install -m 0755 "$TMP/tlswatch" "$ROOT$DATA/bin/tlswatch"
# No link from the PATH: the binary belongs to the node's user, so root
# must never run it once it is handed over. An earlier install's link goes.
if [ -L "$ROOT/usr/local/bin/tlswatch" ]; then
	case "$(readlink "$ROOT/usr/local/bin/tlswatch")" in
	"$DATA"/*) rm -f "$ROOT/usr/local/bin/tlswatch" ;;
	esac
fi
umask 022
cat >"$ROOT$ENVFILE" <<EOF
# tlswatch node, written by the install script from $SERVER
TLSWATCH_NODE_SERVER=$SERVER
TLSWATCH_NODE_DATA=$DATA
# CIDRs this node may probe, comma separated; empty means any. The server
# shows this list on the node's page but cannot change it. Restart the
# service after a change: systemctl restart tlswatch-node
#TLSWATCH_NODE_ALLOW=10.0.0.0/8,192.168.0.0/16
# Also allow loopback and link-local addresses (Settings › General must too).
#TLSWATCH_NODE_ALLOW_LOCAL=false
# The node replaces its binary only with a release signed by the tlswatch
# release key. TLSWATCH_NODE_NO_UPDATE=true keeps it on this binary;
# TLSWATCH_NODE_ALLOW_UNSIGNED_UPDATE=true also follows development builds.
EOF
echo "$DATA/bin/tlswatch; settings in $ENVFILE"

step "Enrolling with $SERVER"
# The token goes in the environment, not on the command line, where any
# user on this machine could read it in the process list. Root runs the
# binary it just installed, while root still owns the data directory.
TLSWATCH_NODE_TOKEN="$TOKEN" "$ROOT$DATA/bin/tlswatch" node enrol -server "$SERVER" -data "$ROOT$DATA"
chown -R "$NODE_USER:$(id -gn "$NODE_USER")" "$ROOT$DATA"

step "Starting the service tlswatch-node"
cat >"$ROOT$UNIT" <<EOF
[Unit]
Description=tlswatch probe node
Documentation=$SERVER/settings/nodes
After=network-online.target
Wants=network-online.target

[Service]
User=$NODE_USER
EnvironmentFile=$ENVFILE
ExecStart=$DATA/bin/tlswatch node
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable tlswatch-node.service
systemctl restart tlswatch-node.service

echo
echo "Connected to $SERVER as $(hostname); finish in the UI."
