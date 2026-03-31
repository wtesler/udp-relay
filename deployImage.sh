#!/usr/bin/env bash
set -euo pipefail

PROJECT="tesler-udp-relay"
IMAGE="tesler-udp-relay-image"
REGION="us-central1"

cd "$(dirname "${BASH_SOURCE[0]}")"

gcloud config set project "$PROJECT"

# Upload new image
gcloud builds submit --tag "gcr.io/$PROJECT/$IMAGE"

# Delete old images
OLD_IMAGES=$(gcloud container images list-tags "gcr.io/$PROJECT/$IMAGE" --format="get(digest)" | tail -n +2)
for OLD_IMAGE in $OLD_IMAGES; do
    gcloud container images delete "gcr.io/$PROJECT/$IMAGE@$OLD_IMAGE" --quiet
done

echo "Deploy Image Success"
