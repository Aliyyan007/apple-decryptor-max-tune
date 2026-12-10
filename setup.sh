#!/usr/bin/env bash
# MaxTune standalone Apple decryptor — one-shot provisioning for a fresh
# Debian 12/13 VM (tested target: GCP always-free e2-micro).
#
#   sudo bash setup.sh
#
# Installs the upstream wrapper, an authenticated HTTPS/Bearer reverse proxy,
# and the fleet registration sidecar. The unauthenticated wrapper itself is
# bound only to localhost; workers reach the authenticated public proxy.
set -euo pipefail

INSTALL_DIR=/opt/maxtune-decryptor
RELEASE_URL="https://github.com/SyngUp/wrapper/releases/download/wrapper.x86_64.latest/Wrapper.x86_64.latest.zip"

if [ "$(id -u)" != "0" ]; then
    echo "[setup] run as root: sudo bash setup.sh" >&2
    exit 1
fi

echo "[setup] installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq docker.io curl unzip nodejs ca-certificates openssl >/dev/null
systemctl enable --now docker >/dev/null 2>&1 || true

mkdir -p "$INSTALL_DIR/tls"
cd "$INSTALL_DIR"

# ---- upstream wrapper-lite package (native x86_64) ----
if [ ! -f wrapper-release.zip ]; then
    echo "[setup] downloading wrapper-lite release..."
    curl -fsSL "$RELEASE_URL" -o wrapper-release.zip
fi
if [ ! -f Dockerfile ]; then
    echo "[setup] extracting..."
    unzip -q -o wrapper-release.zip
fi

echo "[setup] building wrapper image..."
docker build -t maxtune-apple-wrapper . >/dev/null

# ---- wrapper container — internal only ----
# Public port 12340 belongs to the authenticated sidecar proxy. The raw wrapper
# is reachable only from this VM at 127.0.0.1:12341. rootfs/data is persistent;
# recreating the container does not lose the Apple login.
if docker ps -a --format '{{.Names}}' | grep -qx maxtune-apple-wrapper; then
    echo "[setup] replacing wrapper container with localhost-only networking (login volume is preserved)..."
    docker rm -f maxtune-apple-wrapper >/dev/null
fi
docker run -d \
    --name maxtune-apple-wrapper \
    --restart unless-stopped \
    -p 127.0.0.1:12341:12340 \
    -v "$INSTALL_DIR/rootfs/data:/app/rootfs/data" \
    maxtune-apple-wrapper >/dev/null

# ---- self-signed certificate pinned through the authenticated fleet registry ----
# Workers do not trust this certificate because it is self-signed; they verify
# its exact SHA-256 fingerprint learned through the already-authenticated fleet
# control plane. That gives encrypted transport without needing a domain name.
if [ ! -s tls/cert.pem ] || [ ! -s tls/key.pem ]; then
    echo "[setup] generating pinned TLS certificate..."
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout tls/key.pem -out tls/cert.pem \
        -days 3650 -subj "/CN=maxtune-apple-decryptor" >/dev/null 2>&1
    chmod 600 tls/key.pem
fi
openssl x509 -in tls/cert.pem -noout -fingerprint -sha256 \
    | sed 's/^.*=//' | tr -d ':' | tr '[:lower:]' '[:upper:]' > tls/fingerprint256.txt

# ---- fleet registration sidecar ----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$SCRIPT_DIR/register.mjs" ]; then
    echo "[setup] ERROR: register.mjs not found beside setup.sh — copy the whole apple-decryptor folder" >&2
    exit 1
fi
cp -f "$SCRIPT_DIR/register.mjs" "$INSTALL_DIR/register.mjs"

GENERATED_SECRET=""
if [ ! -f "$INSTALL_DIR/.env" ]; then
    GENERATED_SECRET="$(openssl rand -hex 32)"
    cat > "$INSTALL_DIR/.env" <<EOF
# ── Required: point at the main MaxTune deployment ─────────────────────────
MAXTUNE_MAIN_URL=https://your-main-app.onrender.com

# 32-byte / 256-bit shared fleet secret (64 hex chars). A strong value was
# generated locally below. Copy THE SAME VALUE into the main deployment as
# FLEET_SHARED_KEY (or edit this file to the value already configured there).
FLEET_SHARED_KEY=$GENERATED_SECRET

# Public registration. On GCP leave auto:gcp; the sidecar discovers ephemeral
# external IP changes itself. Elsewhere use https://<server-ip-or-domain>:12340
WRAPPER_PUBLIC_URL=auto:gcp
WRAPPER_PUBLIC_PORT=12340
WRAPPER_LOCAL_URL=http://127.0.0.1:12341

# Conservative for GCP e2-micro: one heavy decryption at a time. Increase only
# after measuring CPU/memory on a stronger VM. Worker concurrency remains 3;
# extra Apple jobs simply wait in the shared queue.
WRAPPER_MAX_CONCURRENCY=1
HEARTBEAT_SECONDS=45
EOF
    chmod 600 "$INSTALL_DIR/.env"
fi

cat > /etc/systemd/system/maxtune-decryptor.service <<EOF
[Unit]
Description=MaxTune authenticated Apple decryptor proxy and registration sidecar
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$INSTALL_DIR/.env
Environment=TLS_CERT_FILE=$INSTALL_DIR/tls/cert.pem
Environment=TLS_KEY_FILE=$INSTALL_DIR/tls/key.pem
Environment=WRAPPER_TLS_FINGERPRINT_FILE=$INSTALL_DIR/tls/fingerprint256.txt
ExecStart=/usr/bin/node $INSTALL_DIR/register.mjs
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# Compatibility cleanup for the pre-authentication service name.
systemctl disable --now maxtune-register >/dev/null 2>&1 || true
rm -f /etc/systemd/system/maxtune-register.service

systemctl daemon-reload
systemctl enable --now maxtune-decryptor >/dev/null 2>&1 || true

cat <<DONE

============================================================
 provisioning complete — manual steps remain
============================================================

1. Edit /opt/maxtune-decryptor/.env:
     sudo nano /opt/maxtune-decryptor/.env
   Set MAXTUNE_MAIN_URL to your main app and make FLEET_SHARED_KEY exactly
   match the main deployment. Then:
     sudo systemctl restart maxtune-decryptor
$(if [ -n "$GENERATED_SECRET" ]; then echo "   Generated decryptor secret (copy into main app if using it): $GENERATED_SECRET"; fi)

2. Log in the Apple account (one time only):
     sudo docker stop maxtune-apple-wrapper
     sudo docker run --rm -it \
       -v /opt/maxtune-decryptor/rootfs/data:/app/rootfs/data \
       maxtune-apple-wrapper \
       ./wrapper -L "your-appleid@email.com:password" -H 0.0.0.0
   Type the 2FA code. Login persists in rootfs/data. Then:
     sudo docker start maxtune-apple-wrapper

3. Verify locally (raw internal wrapper):
     curl http://127.0.0.1:12341/status
   data.regions must be non-empty. Verify public protection:
     curl -ik https://127.0.0.1:12340/status
   should return 401 because no bearer token was supplied.

4. Firewall: expose tcp:12340 only where needed. TLS+Bearer protects the API,
   but source-IP restriction remains recommended defense in depth.

DONE
