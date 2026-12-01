#!/bin/bash
# Runs the demo receiver from an image and checks that it accepts a delivery signed with
# its secret, refuses the same delivery once its body is changed, and stops cleanly.
# The signature is made with OpenSSL, so the check shares no code with what it is checking.
# Usage: smoke-test-receiver.sh <image>
set -euo pipefail

image="$1"
container="receiver-smoke"
address="http://localhost:8081"

# Exported so that docker run can pass it by name and its value is not in a command line.
RECEIVER_SIGNING_SECRET=$(openssl rand -base64 32)
export RECEIVER_SIGNING_SECRET

fail() {
  docker logs "$container" || true
  echo "::error::$1"
  exit 1
}

status_of() {
  curl --silent --output /dev/null --write-out '%{http_code}' "$@" || true
}

docker run --detach --name "$container" --publish 127.0.0.1:8081:8081 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /receiver --env RECEIVER_SIGNING_SECRET "$image" > /dev/null

health_status=""
for attempt in $(seq 1 10); do
  health_status=$(status_of "${address}/healthz")
  [ "$health_status" = "204" ] && break
  echo "Attempt ${attempt}: health check returned '${health_status}', retrying"
  sleep 1
done
[ "$health_status" = "204" ] || fail "Receiver health check returned '${health_status}', expected 204"

body='{"id":"evt_smoke","type":"webhook.test","test":true,"data":{"message":"smoke test"}}'
timestamp=$(date +%s)
signature=$(printf '%s.%s' "$timestamp" "$body" \
  | openssl dgst -sha256 -hmac "$RECEIVER_SIGNING_SECRET" -hex | awk '{ print $NF }')

deliver() {
  status_of --request POST "${address}/events" \
    --header "X-Webhook-Timestamp: ${timestamp}" \
    --header "X-Webhook-Signature: sha256=${signature}" \
    --data-binary "$1"
}

signed_status=$(deliver "$body")
[ "$signed_status" = "204" ] || fail "A signed delivery returned '${signed_status}', expected 204"

changed_status=$(deliver "${body/smoke test/changed}")
[ "$changed_status" = "401" ] || fail "A delivery changed after signing returned '${changed_status}', expected 401"

unsigned_status=$(status_of --request POST "${address}/events" --data-binary "$body")
[ "$unsigned_status" = "400" ] || fail "An unsigned delivery returned '${unsigned_status}', expected 400"

page=$(curl --silent "${address}/")
grep --quiet 'evt_smoke' <<< "$page" || fail "The receiver's page does not list the delivery it accepted"

docker stop "$container" > /dev/null
exit_code=$(docker inspect "$container" --format '{{.State.ExitCode}}')
logs=$(docker logs "$container" 2>&1)
echo "$logs"

if [ "$exit_code" != "0" ] || ! grep --quiet '"msg":"receiver stopped"' <<< "$logs"; then
  fail "Receiver did not shut down gracefully (exit code ${exit_code})"
fi
if grep --quiet --fixed-strings -- "$RECEIVER_SIGNING_SECRET" <<< "$logs"; then
  fail "The receiver's log contains its signing secret"
fi

echo "Receiver accepted a signed delivery (204), refused a changed one (401) and an unsigned one (400), and stopped cleanly"
