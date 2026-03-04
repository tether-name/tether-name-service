#!/bin/bash
set -euo pipefail

PROJECT_ID="tether-name"
REGION="us-central1"
SERVICE="tether-name"
GAR_LOCATION="us-central1-docker.pkg.dev"
IMAGE_TAG=$(git rev-parse --short HEAD)
IMAGE="${GAR_LOCATION}/${PROJECT_ID}/${SERVICE}/${SERVICE}:${IMAGE_TAG}"

echo "🔨 Building fat jar..."
./gradlew clean buildFatJar --no-configuration-cache

echo "☁️ Building Docker image with Cloud Build..."
gcloud builds submit \
  --tag "$IMAGE" \
  --project "$PROJECT_ID" \
  --gcs-log-dir="gs://${PROJECT_ID}_cloudbuild/logs" \
  --quiet

echo "🚀 Deploying to Cloud Run..."
gcloud run deploy "$SERVICE" \
  --image "$IMAGE" \
  --region "$REGION" \
  --project "$PROJECT_ID" \
  --allow-unauthenticated

echo "✅ Backend deployed!"
