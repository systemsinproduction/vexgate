#!/usr/bin/env bash
# Scan every image in images.txt with Trivy and Grype. Needs Docker and about 15 minutes; writes to ./scans.
set -euo pipefail
cd "$(dirname "$0")"
export TRIVY=aquasec/trivy:0.77.0 GRYPE=anchore/grype:v0.124.0
export DB="vexgate-benchmark-$$" # A Docker volume for the scanners' databases, removed at the end
mkdir -p scans
docker volume create "$DB" >/dev/null
trap 'docker volume rm -f "$DB" >/dev/null' EXIT

docker run --rm -v "$DB:/db" "$TRIVY" image --cache-dir /db/trivy --download-db-only --quiet
docker run --rm -v "$DB:/db" -e GRYPE_DB_CACHE_DIR=/db/grype "$GRYPE" db update >/dev/null

scan() {
  image=$1
  name=$(echo "${image%@*}" | tr ':/' '__')
  docker run --rm -v "$DB:/db" "$TRIVY" image --cache-dir /db/trivy --cache-backend memory --skip-db-update \
    --image-src remote --platform linux/amd64 --scanners vuln --format json --quiet "$image" >"scans/$name.trivy.json"
  docker run --rm -v "$DB:/db" -e GRYPE_DB_CACHE_DIR=/db/grype -e GRYPE_DB_AUTO_UPDATE=false "$GRYPE" \
    "registry:$image" --platform linux/amd64 --output json --quiet >"scans/$name.grype.json"
  echo "scanned $image"
}
export -f scan
grep -v '^#' images.txt | xargs -P 3 -I{} bash -euo pipefail -c 'scan "$1"' _ {}
