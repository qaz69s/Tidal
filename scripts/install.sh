#!/usr/bin/env bash
# Tidal one-click server installer (Linux + systemd).
#
#   bash install.sh                              # no domain: self-signed cert + pin
#   bash install.sh --domain vpn.example.com     # Let's Encrypt cert (TCP 443 must be reachable)
#   bash install.sh --uninstall
#
# Options: --domain D  --email E  --port 443  --password P  --fallback HOST:PORT
#          --version vX.Y.Z (default: latest release)  --bin DIR (use local binaries)
set -euo pipefail

REPO="qaz69s/Tidal"
PREFIX=/usr/local/bin
DATA=/var/lib/tidal
CONF=/etc/tidal
UNIT=/etc/systemd/system/tidal.service

DOMAIN="" EMAIL="" PORT=443 PASSWORD="" FALLBACK="" VERSION="latest" BIN="" UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    --fallback) FALLBACK="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
command -v systemctl >/dev/null || die "systemd is required"

if [ "$UNINSTALL" = 1 ]; then
  systemctl disable --now tidal 2>/dev/null || true
  rm -f "$UNIT" "$PREFIX/tidal-server" "$PREFIX/tidal-client"
  systemctl daemon-reload
  say "removed (certificates and config kept in $DATA and $CONF)"
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv7) ARCH=armv7 ;;
  i386|i686) ARCH=386 ;;
  *) die "unsupported arch $(uname -m)" ;;
esac

if [ -n "$BIN" ]; then
  say "installing local binaries from $BIN"
  install -m 0755 "$BIN/tidal-server" "$PREFIX/tidal-server"
  [ -f "$BIN/tidal-client" ] && install -m 0755 "$BIN/tidal-client" "$PREFIX/tidal-client"
else
  NAME="tidal-linux-$ARCH"
  if [ "$VERSION" = latest ]; then
    URL="https://github.com/$REPO/releases/latest/download/$NAME.tar.gz"
  else
    URL="https://github.com/$REPO/releases/download/$VERSION/$NAME.tar.gz"
  fi
  say "downloading $URL"
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "$URL" -o "$TMP/t.tgz" || die "download failed"
  tar xzf "$TMP/t.tgz" -C "$TMP"
  install -m 0755 "$TMP/$NAME/tidal-server" "$PREFIX/tidal-server"
  install -m 0755 "$TMP/$NAME/tidal-client" "$PREFIX/tidal-client"
fi
"$PREFIX/tidal-server" -version || true

mkdir -p "$CONF" "$DATA"
chmod 700 "$CONF" "$DATA"
if [ -z "$PASSWORD" ]; then
  if [ -f "$CONF/password" ]; then PASSWORD=$(cat "$CONF/password")
  else PASSWORD=$(head -c 18 /dev/urandom | base64 | tr '+/' '-_'); fi
fi
printf '%s' "$PASSWORD" > "$CONF/password"; chmod 600 "$CONF/password"

ARGS="-listen :$PORT -password-file $CONF/password -data-dir $DATA"
if [ -n "$DOMAIN" ]; then
  ARGS="$ARGS -acme $DOMAIN"
  [ -n "$EMAIL" ] && ARGS="$ARGS -acme-email $EMAIL"
  [ "$PORT" = 443 ] || say "warning: Let's Encrypt TLS-ALPN-01 needs TCP 443; port $PORT will not get a certificate"
else
  ARGS="$ARGS -selfsigned tidal.local"
fi
[ -n "$FALLBACK" ] && ARGS="$ARGS -fallback $FALLBACK"

# bigger UDP buffers for QUIC
cat > /etc/sysctl.d/99-tidal.conf <<SYS
net.core.rmem_max=16777216
net.core.wmem_max=16777216
SYS
sysctl -q -p /etc/sysctl.d/99-tidal.conf || true

cat > "$UNIT" <<UNITEOF
[Unit]
Description=Tidal proxy server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$PREFIX/tidal-server $ARGS
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNITEOF

systemctl daemon-reload
systemctl enable --now tidal
sleep 3
systemctl is-active --quiet tidal || { journalctl -u tidal -n 30 --no-pager; die "service failed to start"; }

HOST="$DOMAIN"
[ -n "$HOST" ] || HOST=$(curl -fsS4 --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')
URI="tidal://$PASSWORD@$HOST:$PORT"
if [ -z "$DOMAIN" ]; then
  PIN=$(openssl x509 -in "$DATA/tidal-selfsigned.pem" -outform der | sha256sum | awk '{print $1}')
  URI="$URI?sni=tidal.local&pin=$PIN"
fi
say "Tidal is running on UDP+TCP $PORT"
echo
echo "  client URI : $URI"
echo "  client     : tidal-client -server '$URI' -socks 127.0.0.1:1080"
echo
say "open UDP and TCP port $PORT in your firewall / cloud security group"
