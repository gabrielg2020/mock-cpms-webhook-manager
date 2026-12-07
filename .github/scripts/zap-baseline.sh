#!/bin/bash
# Runs the manager from an image with demo data and scans it with the OWASP ZAP baseline,
# once signed out and once signed in as the demo admin. ZAP follows the links, reads what
# comes back and judges it by the plan in .zap/baseline.yaml; it does not attack anything.
# Fails if ZAP raises an alert the plan does not accept, if ZAP sent anything other than
# reads, or if the signed-in scan turns out not to have been signed in.
# Usage: zap-baseline.sh <image> <report directory> [port]
set -euo pipefail

image="$1"
mkdir -p "$2"
reports=$(realpath "$2")
port="${3:-8080}"

repository=$(realpath "$(dirname "$0")/../..")
plan="${repository}/.zap/baseline.yaml"
# The scanner is pinned in a Dockerfile, where Dependabot looks for image versions.
read -r _ zap_image < "${repository}/.zap/Dockerfile"

network="zap-scan"
container="zap-target"
address="http://localhost:${port}"
export ZAP_TARGET="http://${container}:8080"

# Exported so that docker run can pass them by name and their values are not in a command line.
SEED_ADMIN_PASSWORD=$(openssl rand -hex 16)
SEED_MEMBER_PASSWORD=$(openssl rand -hex 16)
SECRET_ENCRYPTION_KEY=$(openssl rand -base64 32)
export SEED_ADMIN_PASSWORD SEED_MEMBER_PASSWORD SECRET_ENCRYPTION_KEY

cleanup() {
  docker rm --force "$container" > /dev/null 2>&1 || true
  docker network rm "$network" > /dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  docker logs "$container" || true
  echo "::error::$1"
  exit 1
}

status_of() {
  curl --silent --output /dev/null --write-out '%{http_code}' "$@" || true
}

alerts_not_accepted=false

scan() {
  local name="$1"
  local directory="${reports}/${name}"
  mkdir -p "$directory"
  # ZAP runs as its own user inside its container, which is not the user that made this directory.
  chmod a+rwx "$directory"

  # With -silent ZAP makes no request of its own (no update, no statistics), so every run
  # uses exactly the rules that are in the pinned image.
  echo "::group::ZAP baseline, ${name}"
  local zap_status=0
  docker run --rm --network "$network" \
    --volume "${plan}:/zap/baseline.yaml:ro" --volume "${directory}:/zap/wrk:rw" \
    --env ZAP_TARGET --env ZAP_AUTH_HEADER --env ZAP_AUTH_HEADER_VALUE --env ZAP_AUTH_HEADER_SITE \
    "$zap_image" zap.sh -cmd -silent -autorun /zap/baseline.yaml || zap_status=$?
  echo "::endgroup::"
  [ "$zap_status" = "0" ] || fail "ZAP did not finish the ${name} scan (exit code ${zap_status})"

  local not_accepted
  not_accepted=$(jq '.warn + .fail' "${directory}/summary.json") \
    || fail "ZAP left no summary of the ${name} scan"
  if [ "$not_accepted" != "0" ]; then
    echo "::error::The ${name} scan raised alerts from ${not_accepted} rule(s) that .zap/baseline.yaml does not accept (WARN-NEW and FAIL-NEW above; the pages are in ${name}/report.html)"
    alerts_not_accepted=true
  fi
}

# The two containers share a network of their own, where ZAP reaches the manager by name.
docker network create "$network" > /dev/null
docker run --detach --name "$container" --network "$network" --publish "127.0.0.1:${port}:8080" \
  --read-only --tmpfs /data --env DATABASE_PATH=/data/app.db \
  --env SEED_DEMO_DATA=true --env SEED_ADMIN_PASSWORD --env SEED_MEMBER_PASSWORD \
  --env SECRET_ENCRYPTION_KEY \
  --cap-drop ALL --security-opt no-new-privileges "$image" > /dev/null

health_status=""
for attempt in $(seq 1 10); do
  health_status=$(status_of "${address}/healthz")
  [ "$health_status" = "204" ] && break
  echo "Attempt ${attempt}: health check returned '${health_status}', retrying"
  sleep 1
done
[ "$health_status" = "204" ] || fail "Health check returned '${health_status}', expected 204"

scan signed-out

# This script signs in, as a browser's form would, and hands the session to ZAP as a header
# to add to every request to the manager. The cookie is not left to ZAP's own cookie
# handling: the container sets it as the live site does (Secure, named __Host-session), and
# a Secure cookie is not sent back over plain HTTP.
# The password reaches curl on standard input, which keeps it out of the command line.
answer=$(printf '%s' "$SEED_ADMIN_PASSWORD" | curl --silent --output /dev/null \
  --write-out '%{http_code} %header{set-cookie}' --header 'Sec-Fetch-Site: same-origin' \
  --data-urlencode 'email=admin@example.com' --data-urlencode 'password@-' "${address}/sign-in")
sign_in_status=${answer%% *}
set_cookie=${answer#* }
if [ "$sign_in_status" != "303" ] || [ -z "$set_cookie" ]; then
  fail "Signing in as the demo admin returned '${sign_in_status}', expected 303 with a session cookie"
fi

export ZAP_AUTH_HEADER="Cookie"
export ZAP_AUTH_HEADER_VALUE="${set_cookie%%;*}"
export ZAP_AUTH_HEADER_SITE="$container"

scan signed-in

# The manager's own request log is the evidence for what ZAP did to it.
requests=$(docker logs "$container" 2> /dev/null | jq --compact-output 'select(.msg == "request completed")')
posts=$(jq --raw-output 'select(.method == "POST") | .path' <<< "$requests")
admin_pages=$(jq --slurp 'map(select(.path == "/admin" and .status == 200)) | length' <<< "$requests")

if [ "$posts" != "/sign-in" ]; then
  fail "The only POST should be this script's sign-in, but the manager logged: ${posts//$'\n'/ }"
fi
if [ "$admin_pages" = "0" ]; then
  fail "No admin page was served during the signed-in scan, so ZAP was not signed in"
fi
if [ "$alerts_not_accepted" = true ]; then
  exit 1
fi

echo "ZAP read the site signed out and signed in as an admin, sent no request that changes anything, and raised no alert that is not accepted"
