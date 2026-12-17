#!/usr/bin/env bash
# Install or update Weird Corner on a fresh Ubuntu or Debian server.
#
#   First install:  sudo bash deploy/setup.sh forum.example.org
#   Update later:   sudo bash deploy/setup.sh            (pulls, rebuilds, restarts)
#
# What it sets up, all from the distribution's own packages:
#   - the app in a Docker container, listening only on 127.0.0.1:3000
#   - Caddy in front of it, which obtains and renews the HTTPS certificate
#     (if www.<domain> points to the same address, it redirects to <domain>)
#   - data in /var/lib/weirdcorner, settings in /etc/weirdcorner.env
#   - a nightly database backup in /var/backups/weirdcorner (14 days kept)
#   - a firewall allowing only SSH (22), HTTP (80) and HTTPS (443)
#
# Optional environment variables:
#   REPO=<git url>        source repository (default: the one this script came from, or the public repo)
#   SITE_NAME=<name>      display name (default: weirdcorner)
#   SKIP_FIREWALL=1       leave the firewall alone (use this if SSH is not on port 22)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root (sudo bash deploy/setup.sh <domain>)." >&2
  exit 1
fi

APP_DIR=/opt/weirdcorner
DATA_DIR=/var/lib/weirdcorner
BACKUP_DIR=/var/backups/weirdcorner
ENV_FILE=/etc/weirdcorner.env
DEFAULT_REPO=https://github.com/joshuaTTL/weirdcorner.git
REPO="${REPO:-$DEFAULT_REPO}"
DOMAIN="${1:-}"

# On an update the domain is read back from the existing settings.
if [ -z "$DOMAIN" ] && [ -f "$ENV_FILE" ]; then
  DOMAIN="$(sed -n 's#^ORIGIN=https://##p' "$ENV_FILE")"
fi
if [ -z "$DOMAIN" ]; then
  echo "Usage: sudo bash deploy/setup.sh <domain>   e.g. forum.example.org" >&2
  exit 1
fi
case "$DOMAIN" in
  *[!A-Za-z0-9.-]* | .* | *. | *..*)
    echo "\"$DOMAIN\" does not look like a domain name (no https://, no slashes)." >&2
    exit 1
    ;;
esac

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
# A new server usually runs its own package update in its first minutes and holds the package
# lock while it does. Wait for it and try again instead of stopping.
apt_get() {
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if apt-get -o DPkg::Lock::Timeout=300 "$@"; then return 0; fi
    echo "apt-get $1 did not finish (attempt $attempt of 10); trying again in 15 seconds" >&2
    sleep 15
  done
  return 1
}
apt_get update -y
apt_get install -y docker.io caddy git ufw sqlite3 curl openssl cron
# Current Docker wants this plugin for "docker build". Older distributions do not package it
# and build without it, so it is fine if this one is not found.
apt-get -o DPkg::Lock::Timeout=300 install -y docker-buildx >/dev/null 2>&1 || true
systemctl enable --now docker >/dev/null 2>&1 || true

echo "==> Fetching the code"
if [ -d "$APP_DIR/.git" ]; then
  script_before="$(git -C "$APP_DIR" rev-parse HEAD:deploy/setup.sh 2>/dev/null || true)"
  git -C "$APP_DIR" pull --ff-only
  if [ "$(git -C "$APP_DIR" rev-parse HEAD:deploy/setup.sh 2>/dev/null || true)" != "$script_before" ]; then
    # The pull changed this script. Start over with the new copy so its fixes apply on this run.
    echo "==> The setup script was updated; restarting with the new version"
    exec bash "$APP_DIR/deploy/setup.sh" "$@"
  fi
else
  git clone "$REPO" "$APP_DIR"
fi

echo "==> Writing settings"
mkdir -p "$DATA_DIR" "$BACKUP_DIR"
chmod 700 "$DATA_DIR" "$BACKUP_DIR"
if [ ! -f "$ENV_FILE" ]; then
  # Created once. The setup token is what lets you, and only you, claim the founding seat.
  # The subshell keeps the private file mode from applying to anything created later on.
  (
    umask 077
    {
      echo "ORIGIN=https://$DOMAIN"
      echo "SETUP_TOKEN=$(openssl rand -hex 24)"
      echo "SITE_NAME=${SITE_NAME:-weirdcorner}"
      echo "REPO_URL=${REPO%.git}"
    } > "$ENV_FILE"
  )
fi
chmod 600 "$ENV_FILE"
if ! grep -qx "ORIGIN=https://$DOMAIN" "$ENV_FILE"; then
  echo "This server is already set up for a different domain:" >&2
  grep '^ORIGIN=' "$ENV_FILE" >&2
  echo "Passkeys and vouches are bound to the domain, so it cannot be changed in place." >&2
  exit 1
fi

echo "==> Building and starting the app"
docker build -t weirdcorner "$APP_DIR"
docker rm -f weirdcorner >/dev/null 2>&1 || true
docker run -d --name weirdcorner --restart unless-stopped \
  --env-file "$ENV_FILE" \
  --log-opt max-size=10m --log-opt max-file=3 \
  -v "$DATA_DIR:/data" \
  -p 127.0.0.1:3000:3000 \
  weirdcorner >/dev/null

echo "==> Configuring HTTPS"
cat > /etc/caddy/Caddyfile <<CADDY
$DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:3000
}
CADDY
# Many registrars create "www" as an alias of the bare domain. If it leads to the same address,
# answer there too and send visitors on to the real one instead of failing with a certificate error.
site_ips="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u || true)"
www_ips="$(getent ahostsv4 "www.$DOMAIN" | awk '{print $1}' | sort -u || true)"
if [ -n "$www_ips" ] && [ "$www_ips" = "$site_ips" ]; then
  echo "    www.$DOMAIN leads to the same address; it will redirect to $DOMAIN"
  cat >> /etc/caddy/Caddyfile <<CADDY
www.$DOMAIN {
	redir https://$DOMAIN{uri} permanent
}
CADDY
fi
systemctl enable caddy >/dev/null 2>&1 || true
systemctl restart caddy

echo "==> Scheduling nightly backups"
cat > /etc/cron.daily/weirdcorner-backup <<'CRON'
#!/bin/sh
# Consistent copy of the live database, 14 days kept.
set -e
sqlite3 /var/lib/weirdcorner/forum.db ".backup '/var/backups/weirdcorner/forum-$(date +%F).db'"
find /var/backups/weirdcorner -name 'forum-*.db' -mtime +14 -delete
CRON
chmod 755 /etc/cron.daily/weirdcorner-backup

if [ "${SKIP_FIREWALL:-0}" != "1" ]; then
  echo "==> Firewall: allowing SSH, HTTP and HTTPS only"
  ufw allow 22/tcp >/dev/null
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw --force enable >/dev/null
fi

echo "==> Checking the app"
ok=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" -ne 1 ]; then
  echo "The app did not start. Last log lines:" >&2
  docker logs --tail 30 weirdcorner >&2 || true
  exit 1
fi

SERVER_IP="$(curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
cat <<DONE

Weird Corner is running.

1. DNS: point an A record for $DOMAIN at this server: $SERVER_IP
   Caddy fetches the HTTPS certificate by itself once the record is live.

2. Then open https://$DOMAIN/join straight away and register.
   The first person to join becomes the founding member. You will need this setup token:

   $(sed -n 's/^SETUP_TOKEN=//p' "$ENV_FILE")

   (It is also stored in $ENV_FILE. Keep it private.)

To update later: push to the repository, then run this script again with no arguments.
Logs: docker logs -f weirdcorner     Data: $DATA_DIR     Backups: $BACKUP_DIR
DONE
