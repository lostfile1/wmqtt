#!/bin/sh
# wmqtt-letsencrypt.sh - a real TLS certificate for Mosquitto from Let's Encrypt.
#
#   sudo tools/wmqtt-letsencrypt.sh chat.example.org you@example.org
#
# What it does:
#   1. gets a certificate with certbot (standalone: port 80 must be free and reachable
#      from the internet for a minute; use --webroot DIR if a web server already runs)
#   2. copies it to /etc/mosquitto/certs/<domain>/ where the mosquitto user can read it
#   3. writes /etc/mosquitto/conf.d/wmqtt-tls.conf: a TLS listener on port 8883
#   4. installs a renewal hook that copies new certificates and tells Mosquitto to reload
# Clients then connect with TLS ticked and no CA file: the system's certificates trust it.
# Works with dynamic DNS names (like something.ddns.net) as long as the name points here.
set -eu
DOMAIN=${1:-}
EMAIL=${2:-}
WEBROOT=""
[ "${3:-}" = "--webroot" ] && WEBROOT=${4:-}
if [ -z "$DOMAIN" ] || [ -z "$EMAIL" ]; then
	echo "usage: $0 domain email [--webroot dir]" >&2
	exit 2
fi
[ "$(id -u)" = 0 ] || { echo "run it as root (sudo)" >&2; exit 1; }
command -v certbot >/dev/null 2>&1 || { echo "install certbot first (apt install certbot / pacman -S certbot)" >&2; exit 1; }
MUSER=$(id -u mosquitto >/dev/null 2>&1 && echo mosquitto || echo root)

if [ -n "$WEBROOT" ]; then
	certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" -m "$EMAIL" --agree-tos -n
else
	certbot certonly --standalone -d "$DOMAIN" -m "$EMAIL" --agree-tos -n
fi

HOOK=/etc/letsencrypt/renewal-hooks/deploy/wmqtt-mosquitto.sh
mkdir -p "$(dirname "$HOOK")"
cat > "$HOOK" <<HOOKEOF
#!/bin/sh
# copies renewed certificates for Mosquitto (written by wmqtt-letsencrypt.sh)
set -e
D=/etc/mosquitto/certs/$DOMAIN
mkdir -p "\$D"
cp -L /etc/letsencrypt/live/$DOMAIN/fullchain.pem "\$D/fullchain.pem"
cp -L /etc/letsencrypt/live/$DOMAIN/privkey.pem "\$D/privkey.pem"
chown $MUSER "\$D"/*.pem
chmod 600 "\$D/privkey.pem"
# Mosquitto reloads certificates on SIGHUP
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet mosquitto; then
	systemctl kill -s HUP mosquitto
else
	pkill -HUP -x mosquitto || true
fi
HOOKEOF
chmod 755 "$HOOK"
RENEWED_LINEAGE=/etc/letsencrypt/live/$DOMAIN "$HOOK"

mkdir -p /etc/mosquitto/conf.d
CONF=/etc/mosquitto/conf.d/wmqtt-tls.conf
cat > "$CONF" <<CONFEOF
# TLS for WMQtt (written by wmqtt-letsencrypt.sh)
listener 8883
certfile /etc/mosquitto/certs/$DOMAIN/fullchain.pem
keyfile /etc/mosquitto/certs/$DOMAIN/privkey.pem
CONFEOF
if ! grep -q '^include_dir /etc/mosquitto/conf.d' /etc/mosquitto/mosquitto.conf 2>/dev/null; then
	echo "Note: add this line to /etc/mosquitto/mosquitto.conf so the listener is used:"
	echo "  include_dir /etc/mosquitto/conf.d"
fi
echo
echo "Done. Restart Mosquitto once (systemctl restart mosquitto), open port 8883 in your"
echo "firewall and router, and connect with TLS ticked to $DOMAIN port 8883."
echo "If per_listener_settings is on, give the 8883 listener the same plugin lines as 1883."
