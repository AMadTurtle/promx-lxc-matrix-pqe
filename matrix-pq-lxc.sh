#!/usr/bin/env bash
# =============================================================================
#  matrix-pq-lxc.sh
#  Creates a Debian 13 LXC on Proxmox VE and installs a Matrix homeserver
#  (Synapse + PostgreSQL + nginx) with post-quantum hybrid TLS
#  (X25519MLKEM768, i.e. ML-KEM-768 + X25519) on every public port.
#
#  Run ON THE PROXMOX HOST as root:
#     SERVER_NAME=matrix.example.com LE_EMAIL=you@example.com ./matrix-pq-lxc.sh
#
#  What is post-quantum here, and what is not:
#   * PQ:  TLS key exchange for clients -> server (443) and federation
#          peers -> server (8448). Protects traffic against
#          "harvest now, decrypt later".
#   * NOT: Matrix end-to-end encryption (Olm/Megolm) is still classical
#          (Curve25519). That is a protocol/client matter a server can't fix.
#   * NOT: certificate signatures. Public CAs don't issue ML-DSA certs yet,
#          so authentication is still ECDSA.
# =============================================================================
set -euo pipefail

# ---------------------------- settings (override via env) --------------------
SERVER_NAME="${SERVER_NAME:-}"          # REQUIRED: public DNS name, e.g. matrix.example.com
LE_EMAIL="${LE_EMAIL:-}"                # REQUIRED for letsencrypt mode
TLS_MODE="${TLS_MODE:-letsencrypt}"     # letsencrypt | selfsigned (LAN testing; no federation)
PQ_STRICT="${PQ_STRICT:-0}"             # 1 = ONLY allow ML-KEM hybrid (drops non-PQ clients)
ADMIN_USER="${ADMIN_USER:-admin}"

CTID="${CTID:-$(pvesh get /cluster/nextid)}"
CT_HOSTNAME="${CT_HOSTNAME:-matrix}"
CORES="${CORES:-2}"
MEMORY="${MEMORY:-2048}"                # MB
SWAP="${SWAP:-512}"                     # MB
DISK_GB="${DISK_GB:-16}"
BRIDGE="${BRIDGE:-vmbr0}"
IP="${IP:-dhcp}"                        # dhcp, or CIDR e.g. 192.168.1.50/24
GATEWAY="${GATEWAY:-}"                  # required if IP is static
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}"
ROOTFS_STORAGE="${ROOTFS_STORAGE:-}"    # empty = ask interactively
WAIT_SECS="${WAIT_SECS:-600}"           # max wait for CT network and Synapse startup
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-}"  # optional: path to authorized_keys to inject

# ---------------------------- helpers ----------------------------------------
c_info() { printf '\e[1;34m[*]\e[0m %s\n' "$*"; }
c_ok()   { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
die()    { printf '\e[1;31m[!]\e[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------- preflight --------------------------------------
[[ $EUID -eq 0 ]]                || die "Run as root on the Proxmox host."
command -v pct >/dev/null        || die "pct not found. This must run on a Proxmox VE host."
[[ -n "$SERVER_NAME" ]]          || die "Set SERVER_NAME (e.g. SERVER_NAME=matrix.example.com)."
[[ "$TLS_MODE" =~ ^(letsencrypt|selfsigned)$ ]] || die "TLS_MODE must be letsencrypt or selfsigned."
if [[ "$TLS_MODE" == letsencrypt && -z "$LE_EMAIL" ]]; then
  die "Set LE_EMAIL for Let's Encrypt (or use TLS_MODE=selfsigned)."
fi
if [[ "$IP" != dhcp && -z "$GATEWAY" ]]; then
  die "Static IP needs GATEWAY too."
fi
pct status "$CTID" &>/dev/null && die "CTID $CTID already exists."

# ---------------------------- pick install drive -----------------------------
if [[ -z "$ROOTFS_STORAGE" ]]; then
  mapfile -t STORES < <(pvesm status -content rootdir 2>/dev/null | awk 'NR>1 && $3=="active" {print $1}')
  [[ ${#STORES[@]} -gt 0 ]] || die "No active storage that can hold container disks."
  echo
  echo "Which drive/storage should the container be installed to?"
  printf '  %-4s %-20s %-10s %12s\n' "#" "STORAGE" "TYPE" "FREE"
  for i in "${!STORES[@]}"; do
    read -r _ TYPE _ _ _ AVAIL _ < <(pvesm status -storage "${STORES[$i]}" | awk 'NR==2')
    printf '  %-4s %-20s %-10s %9.1f GiB\n' "$((i+1))" "${STORES[$i]}" "$TYPE" "$(awk -v k="$AVAIL" 'BEGIN{print k/1048576}')"
  done
  while :; do
    read -rp "Select [1-${#STORES[@]}]: " CHOICE
    if [[ "$CHOICE" =~ ^[0-9]+$ ]] && (( CHOICE >= 1 && CHOICE <= ${#STORES[@]} )); then
      ROOTFS_STORAGE="${STORES[$((CHOICE-1))]}"
      break
    fi
    echo "Invalid choice."
  done
fi
pvesm status -storage "$ROOTFS_STORAGE" &>/dev/null || die "Storage '$ROOTFS_STORAGE' not found."
c_ok "Installing to storage: $ROOTFS_STORAGE (${DISK_GB} GB)"

# ---------------------------- template ---------------------------------------
c_info "Updating template list..."
pveam update >/dev/null
TEMPLATE="$(pveam available --section system | awk '/debian-13-standard/ {print $2}' | sort -V | tail -n1)"
[[ -n "$TEMPLATE" ]] || die "No Debian 13 template found in pveam."
if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE"; then
  c_info "Downloading $TEMPLATE..."
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi

# ---------------------------- create container -------------------------------
NET="name=eth0,bridge=${BRIDGE},ip=${IP}"
[[ -n "$GATEWAY" ]] && NET+=",gw=${GATEWAY}"

CREATE_ARGS=(
  "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}"
  --hostname "$CT_HOSTNAME"
  --cores "$CORES" --memory "$MEMORY" --swap "$SWAP"
  --rootfs "${ROOTFS_STORAGE}:${DISK_GB}"
  --net0 "$NET"
  --unprivileged 1
  --features nesting=1
  --onboot 1
  --ostype debian
)
[[ -n "$SSH_PUBKEY_FILE" ]] && CREATE_ARGS+=(--ssh-public-keys "$SSH_PUBKEY_FILE")

c_info "Creating LXC $CTID ($CT_HOSTNAME)..."
pct create "${CREATE_ARGS[@]}"
if ! pct start "$CTID"; then
  echo
  c_info "Container failed to start. Debug output (relevant lines):"
  pct start "$CTID" --debug 2>&1 | grep -iE 'error|fail|denied|unsupported|apparmor|permission' | tail -n 40 || true
  echo
  echo "    Storage used: $ROOTFS_STORAGE ($(pvesm status -storage "$ROOTFS_STORAGE" | awk 'NR==2{print $2}'))"
  echo "    Clean up with: pct destroy $CTID --purge"
  die "LXC start failed (see lines above)."
fi

c_info "Waiting for network inside the container..."
for ((t=0; t<WAIT_SECS; t+=5)); do
  pct exec "$CTID" -- getent hosts deb.debian.org &>/dev/null && break
  (( t % 30 == 0 )) && echo "    ...still waiting (${t}s / ${WAIT_SECS}s)"
  sleep 5
done
pct exec "$CTID" -- getent hosts deb.debian.org &>/dev/null || die "Container has no network/DNS."

# ---------------------------- push settings + inner installer ----------------
ENV_FILE="$(mktemp)"
INNER_FILE="$(mktemp)"
trap 'rm -f "$ENV_FILE" "$INNER_FILE"' EXIT

cat >"$ENV_FILE" <<EOF
SERVER_NAME='${SERVER_NAME}'
LE_EMAIL='${LE_EMAIL}'
TLS_MODE='${TLS_MODE}'
PQ_STRICT='${PQ_STRICT}'
ADMIN_USER='${ADMIN_USER}'
WAIT_SECS='${WAIT_SECS}'
EOF

cat >"$INNER_FILE" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
source /root/matrix-install.env
export DEBIAN_FRONTEND=noninteractive

log() { printf '\e[1;34m[ct]\e[0m %s\n' "$*"; }
rand() { openssl rand -hex "${1:-32}"; }

log "Updating system..."
apt-get update -q
apt-get -y -q full-upgrade
apt-get -y -q install curl gnupg ca-certificates openssl nginx postgresql \
  certbot python3-certbot-nginx

# --- confirm this OpenSSL can do ML-KEM (Debian 13 ships OpenSSL 3.5) --------
log "OpenSSL: $(openssl version)"
if ! openssl list -kem-algorithms 2>/dev/null | grep -qi 'mlkem768'; then
  echo "This OpenSSL lacks ML-KEM support; post-quantum TLS is impossible here." >&2
  exit 1
fi

# --- Synapse from the official matrix.org repo ------------------------------
log "Adding packages.matrix.org repository..."
curl -fsSLo /usr/share/keyrings/matrix-org-archive-keyring.gpg \
  https://packages.matrix.org/debian/matrix-org-archive-keyring.gpg
CODENAME="$(. /etc/os-release && echo "$VERSION_CODENAME")"
echo "deb [signed-by=/usr/share/keyrings/matrix-org-archive-keyring.gpg] https://packages.matrix.org/debian/ ${CODENAME} main" \
  >/etc/apt/sources.list.d/matrix-org.list
echo "matrix-synapse-py3 matrix-synapse/server-name string ${SERVER_NAME}" | debconf-set-selections
echo "matrix-synapse-py3 matrix-synapse/report-stats boolean false"       | debconf-set-selections
apt-get update -q
apt-get -y -q install matrix-synapse-py3
systemctl stop matrix-synapse

# --- PostgreSQL --------------------------------------------------------------
log "Configuring PostgreSQL..."
DB_PASS="$(rand 24)"
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q \
  -c "CREATE ROLE synapse LOGIN PASSWORD '${DB_PASS}';"
runuser -u postgres -- createdb --encoding=UTF8 --locale=C --template=template0 \
  --owner=synapse synapse

# --- Synapse config ----------------------------------------------------------
log "Writing Synapse config..."
REG_SECRET="$(rand 32)"
cat >/etc/matrix-synapse/homeserver.yaml <<EOF
# Managed by matrix-pq-lxc.sh
server_name: "${SERVER_NAME}"
public_baseurl: "https://${SERVER_NAME}/"
pid_file: "/var/run/matrix-synapse.pid"

listeners:
  - port: 8008
    bind_addresses: ['127.0.0.1', '::1']
    type: http
    tls: false
    x_forwarded: true
    resources:
      - names: [client, federation]
        compress: false

database:
  name: psycopg2
  args:
    user: synapse
    password: "${DB_PASS}"
    database: synapse
    host: 127.0.0.1
    cp_min: 5
    cp_max: 10

log_config: "/etc/matrix-synapse/log.yaml"
media_store_path: /var/lib/matrix-synapse/media
signing_key_path: "/etc/matrix-synapse/homeserver.signing.key"

enable_registration: false
registration_shared_secret: "${REG_SECRET}"
macaroon_secret_key: "$(rand 32)"
form_secret: "$(rand 32)"

max_upload_size: 100M
url_preview_enabled: false
report_stats: false

trusted_key_servers:
  - server_name: "matrix.org"
suppress_key_server_warning: true
EOF
chown root:matrix-synapse /etc/matrix-synapse/homeserver.yaml
chmod 640 /etc/matrix-synapse/homeserver.yaml

# --- TLS certificate ---------------------------------------------------------
mkdir -p /var/www/html
cat >/etc/nginx/sites-available/matrix <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${SERVER_NAME};
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://\$host\$request_uri; }
}
EOF
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/matrix /etc/nginx/sites-enabled/matrix
systemctl reload nginx

if [[ "$TLS_MODE" == letsencrypt ]]; then
  log "Requesting Let's Encrypt certificate (needs public DNS + port 80 reaching this CT)..."
  certbot certonly --webroot -w /var/www/html -d "$SERVER_NAME" \
    --key-type ecdsa --elliptic-curve secp384r1 \
    --non-interactive --agree-tos -m "$LE_EMAIL" \
    --deploy-hook "systemctl reload nginx"
  CERT="/etc/letsencrypt/live/${SERVER_NAME}/fullchain.pem"
  KEY="/etc/letsencrypt/live/${SERVER_NAME}/privkey.pem"
else
  log "Generating self-signed ECDSA P-384 certificate..."
  mkdir -p /etc/ssl/matrix
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -days 825 -subj "/CN=${SERVER_NAME}" -addext "subjectAltName=DNS:${SERVER_NAME}" \
    -keyout /etc/ssl/matrix/privkey.pem -out /etc/ssl/matrix/fullchain.pem
  chmod 600 /etc/ssl/matrix/privkey.pem
  CERT=/etc/ssl/matrix/fullchain.pem
  KEY=/etc/ssl/matrix/privkey.pem
fi

# --- nginx with post-quantum hybrid key exchange -----------------------------
if [[ "$PQ_STRICT" == 1 ]]; then
  # Only hybrid PQ groups; any client without ML-KEM fails the handshake.
  TLS_GROUPS="X25519MLKEM768:SecP384r1MLKEM1024"
  PROTOCOLS="TLSv1.3"
else
  # PQ hybrid preferred, classical fallback for older clients/servers.
  TLS_GROUPS="X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:prime256v1"
  PROTOCOLS="TLSv1.2 TLSv1.3"
fi

log "Writing nginx config (groups: ${TLS_GROUPS})..."
cat >/etc/nginx/sites-available/matrix <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${SERVER_NAME};
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://\$host\$request_uri; }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    # Federation port
    listen 8448 ssl default_server;
    listen [::]:8448 ssl default_server;
    http2 on;
    server_name ${SERVER_NAME};

    ssl_certificate     ${CERT};
    ssl_certificate_key ${KEY};

    # ---- Post-quantum hybrid key exchange (ML-KEM via OpenSSL 3.5) ----
    ssl_protocols ${PROTOCOLS};
    ssl_ecdh_curve ${TLS_GROUPS};
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:MatrixTLS:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options nosniff always;

    client_max_body_size 100M;

    # Lets other servers/clients find us on 443 as well as 8448
    location = /.well-known/matrix/server {
        default_type application/json;
        add_header Access-Control-Allow-Origin * always;
        return 200 '{"m.server":"${SERVER_NAME}:443"}';
    }
    location = /.well-known/matrix/client {
        default_type application/json;
        add_header Access-Control-Allow-Origin * always;
        return 200 '{"m.homeserver":{"base_url":"https://${SERVER_NAME}"}}';
    }

    location ~ ^(/_matrix|/_synapse/client) {
        proxy_pass http://127.0.0.1:8008;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Host \$host:\$server_port;
        proxy_http_version 1.1;
        proxy_read_timeout 600s;
    }

    location / { return 404; }
}
EOF
nginx -t
systemctl reload nginx

# --- start Synapse and create admin -----------------------------------------
log "Starting Synapse..."
systemctl enable --now matrix-synapse
for ((t=0; t<WAIT_SECS; t+=5)); do
  curl -fs http://127.0.0.1:8008/health >/dev/null && break
  (( t % 30 == 0 )) && echo "    ...Synapse still starting (${t}s / ${WAIT_SECS}s)"
  sleep 5
done
curl -fs http://127.0.0.1:8008/health >/dev/null || { journalctl -u matrix-synapse -n 50 --no-pager; exit 1; }

ADMIN_PASS="$(openssl rand -base64 18 | tr -d '/+=' )"
register_new_matrix_user -u "$ADMIN_USER" -p "$ADMIN_PASS" -a \
  -c /etc/matrix-synapse/homeserver.yaml http://127.0.0.1:8008

umask 077
cat >/root/matrix-credentials.txt <<EOF
Matrix server:   https://${SERVER_NAME}
Admin user:      @${ADMIN_USER}:${SERVER_NAME}
Admin password:  ${ADMIN_PASS}
Postgres pass:   ${DB_PASS}
Reg. secret:     ${REG_SECRET}
EOF

# --- verify PQ handshake -----------------------------------------------------
log "Verifying post-quantum handshake..."
for PORT in 443 8448; do
  RES="$(openssl s_client -connect 127.0.0.1:${PORT} -servername "$SERVER_NAME" \
          -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'negotiated.*group|temp key' || true)"
  echo "  port ${PORT}: ${RES:-<could not read group; check manually>}"
done

# Informational: Synapse's OWN outbound federation TLS uses the OpenSSL bundled
# with Python 'cryptography' in its venv, not nginx's.
/opt/venvs/matrix-synapse/bin/python -c \
 'from cryptography.hazmat.backends.openssl import backend as b; print("  Synapse outbound TLS lib:", b.openssl_version_text())' \
 2>/dev/null || true

rm -f /root/matrix-install.env
log "Done."
INNER

pct push "$CTID" "$ENV_FILE"   /root/matrix-install.env --perms 600
pct push "$CTID" "$INNER_FILE" /root/matrix-install.sh  --perms 700

c_info "Running installer inside CT $CTID..."
pct exec "$CTID" -- bash /root/matrix-install.sh

CT_IP="$(pct exec "$CTID" -- hostname -I | awk '{print $1}')"
echo
c_ok "Matrix homeserver is up in CT $CTID ($CT_IP)."
echo "    Credentials:  pct exec $CTID -- cat /root/matrix-credentials.txt"
echo "    Forward TCP 80, 443 and 8448 from your router to $CT_IP."
echo "    Test federation: https://federationtester.matrix.org/#${SERVER_NAME}"
echo "    Test PQ from any machine with OpenSSL 3.5+:"
echo "      openssl s_client -connect ${SERVER_NAME}:443 -groups X25519MLKEM768 </dev/null | grep -i group"
