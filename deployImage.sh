#!/usr/bin/env bash
set -euo pipefail

PROJECT="tesler-udp-relay"
IMAGE="tesler-udp-relay-image"

cd "$(dirname "${BASH_SOURCE[0]}")"

gcloud config set project "$PROJECT"

# Upload new image
gcloud builds submit --tag "gcr.io/$PROJECT/$IMAGE"

# Delete old images (keep the newest digest)
gcloud container images list-tags "gcr.io/$PROJECT/$IMAGE" --format="get(digest)" \
    | tail -n +2 \
    | while IFS= read -r OLD_IMAGE; do
        if [[ -n "$OLD_IMAGE" ]]; then
            gcloud container images delete "gcr.io/$PROJECT/$IMAGE@$OLD_IMAGE" --quiet
        fi
    done

echo "Deploy Image Success"
