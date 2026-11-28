#!/usr/bin/env bash
set -euo pipefail

PROJECT="tesler-udp-relay"
IMAGE="tesler-udp-relay-image"
ZONE="us-central1-a"
INSTANCE_NAME="tesler-udp-relay-vm"
MACHINE_TYPE="c3-highcpu-4"

# Kernel UDP socket buffer & backlog tuning (16 MiB max lets the relay's 8 MiB
# SO_RCVBUF/SO_SNDBUF take full effect under Linux's 2x internal accounting).
SYSCTL_ARGS=(
    "net.core.rmem_max=16777216"
    "net.core.wmem_max=16777216"
    "net.core.rmem_default=8388608"
    "net.core.wmem_default=8388608"
    "net.core.netdev_max_backlog=16384"
)

STARTUP_SCRIPT="#!/usr/bin/env bash
set -euo pipefail
sysctl -w ${SYSCTL_ARGS[*]}
"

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

# 2. Deploy the container to a VM with tuned host kernel sysctls
FULL_IMAGE_PATH="gcr.io/$PROJECT/$IMAGE"

if gcloud compute instances describe "$INSTANCE_NAME" --zone "$ZONE" >/dev/null 2>&1; then
    echo "Persisting kernel UDP sysctls in VM startup-script metadata..."
    gcloud compute instances add-metadata "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --metadata="startup-script=$STARTUP_SCRIPT" \
        --quiet

    echo "Applying kernel UDP sysctls live on $INSTANCE_NAME..."
    gcloud compute ssh "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --command="sudo sysctl -w ${SYSCTL_ARGS[*]}" \
        --quiet

    echo "Updating existing VM: $INSTANCE_NAME"
    gcloud compute instances update-container "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --container-image "$FULL_IMAGE_PATH" \
        --quiet
else
    echo "Creating new VM: $INSTANCE_NAME"
    gcloud compute instances create-with-container "$INSTANCE_NAME" \
        --zone "$ZONE" \
        --machine-type "$MACHINE_TYPE" \
        --tags "udp-relay-node" \
        --metadata="startup-script=$STARTUP_SCRIPT" \
        --container-image "$FULL_IMAGE_PATH" \
        --quiet
fi

echo "Deploy Service Success"
