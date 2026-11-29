#!/usr/bin/env bash
set -euo pipefail

PROJECT="tesler-udp-relay"
IMAGE="tesler-udp-relay-image"
ZONE="us-central1-a"
INSTANCE_NAME="tesler-udp-relay-vm"
MACHINE_TYPE="c3-highcpu-4"
CONTAINER_NAME="udp-relay"
FULL_IMAGE_PATH="gcr.io/$PROJECT/$IMAGE"

# Kernel UDP socket buffer & backlog tuning (16 MiB max lets the relay's 8 MiB
# SO_RCVBUF/SO_SNDBUF take full effect under Linux's 2x internal accounting).
SYSCTL_ARGS=(
    "net.core.rmem_max=16777216"
    "net.core.wmem_max=16777216"
    "net.core.rmem_default=8388608"
    "net.core.wmem_default=8388608"
    "net.core.netdev_max_backlog=16384"
)

# Write the startup script to a temporary file so `--metadata-from-file` passes
# commas and `=` characters verbatim without gcloud splitting metadata items.
TMP_SCRIPT="$(mktemp)"
trap 'rm -f "$TMP_SCRIPT"' EXIT

cat > "$TMP_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail

# 1. Apply host UDP kernel buffer & backlog tuning
sysctl -w ${SYSCTL_ARGS[*]}

# 2. Open Container-Optimized OS host firewall (default INPUT policy is DROP)
iptables -C INPUT -p tcp --dport 8080 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 8080 -j ACCEPT
iptables -C INPUT -p udp --dport 7878 -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport 7878 -j ACCEPT
ip6tables -C INPUT -p tcp --dport 8080 -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p tcp --dport 8080 -j ACCEPT || true
ip6tables -C INPUT -p udp --dport 7878 -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p udp --dport 7878 -j ACCEPT || true

# 3. Authenticate Docker against GCR / Artifact Registry using VM service account
mkdir -p /var/lib/udp-relay
export HOME=/var/lib/udp-relay
docker-credential-gcr configure-docker --registries=gcr.io,us-central1-docker.pkg.dev

# 4. Pull latest image and (re)start container with host networking
docker pull "$FULL_IMAGE_PATH"

if docker ps -a --format '{{.Names}}' | grep -qx '$CONTAINER_NAME'; then
    docker stop -t 10 '$CONTAINER_NAME' || true
    docker rm -f '$CONTAINER_NAME' || true
fi

docker run -d \\
    --name '$CONTAINER_NAME' \\
    --restart=always \\
    --network=host \\
    --log-opt max-size=10m \\
    --log-opt max-file=3 \\
    "$FULL_IMAGE_PATH"

# Clean up dangling previous images to keep boot disk tidy
docker image prune -f >/dev/null 2>&1 || true
EOF

cd "$(dirname "${BASH_SOURCE[0]}")"

gcloud config set project "$PROJECT"

# 1. Create firewall rules if they don't exist
echo "Checking firewall rules..."
if ! gcloud compute firewall-rules describe allow-udp-relay-data >/dev/null 2>&1; then
    echo "Creating UDP firewall rule..."
    gcloud compute firewall-rules create allow-udp-relay-data --allow udp:7878 --target-tags udp-relay-node --quiet
fi

if ! gcloud compute firewall-rules describe allow-udp-relay-control >/dev/null 2>&1; then
    echo "Creating TCP firewall rule..."
    gcloud compute firewall-rules create allow-udp-relay-control --allow tcp:8080 --target-tags udp-relay-node --quiet
fi

# 2. Create or update the Container-Optimized OS VM
if gcloud compute instances describe "$INSTANCE_NAME" --zone "$ZONE" >/dev/null 2>&1; then
    echo "Updating startup-script metadata on existing VM: $INSTANCE_NAME"
    gcloud compute instances add-metadata "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --metadata-from-file="startup-script=$TMP_SCRIPT" \
        --quiet

    echo "Resetting $INSTANCE_NAME to apply updated startup-script (~10s; keeps same IP)..."
    gcloud compute instances reset "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --quiet
else
    echo "Creating new Container-Optimized OS VM: $INSTANCE_NAME"
    gcloud compute instances create "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --machine-type "$MACHINE_TYPE" \
        --image-family=cos-stable \
        --image-project=cos-cloud \
        --tags "udp-relay-node" \
        --scopes=storage-ro,logging-write,monitoring-write \
        --metadata-from-file="startup-script=$TMP_SCRIPT" \
        --quiet
    echo "Note: startup-script is pulling and starting '$CONTAINER_NAME' on boot (~30s)."
fi

echo "Deploy Service Success"
