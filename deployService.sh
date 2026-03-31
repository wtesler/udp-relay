#!/usr/bin/env bash
set -euo pipefail

PROJECT="tesler-udp-relay"
IMAGE="tesler-udp-relay-image"
ZONE="us-central1-a"
INSTANCE_NAME="tesler-udp-relay-vm"
MACHINE_TYPE="c3-highcpu-4"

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

# 2. Deploy the container to a VM
FULL_IMAGE_PATH="gcr.io/$PROJECT/$IMAGE"

if gcloud compute instances describe "$INSTANCE_NAME" --zone "$ZONE" >/dev/null 2>&1; then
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
        --container-image "$FULL_IMAGE_PATH" \
        --quiet
fi

echo "Deploy Service Success"
