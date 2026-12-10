#!/usr/bin/env bash
# Runs ./gradlew with the given arguments, running it again with backoff when a repository answered
# HTTP 429. Gradle's own retries of a 429 give up after about three seconds.
set -uo pipefail

attempts=4
delay=30
log=$(mktemp)
trap 'rm -f "$log"' EXIT

for attempt in $(seq 1 "$attempts"); do
  ./gradlew "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  if [ "$status" -eq 0 ] || ! grep -q 'Received status code 429' "$log"; then
    exit "$status"
  fi
  if [ "$attempt" -lt "$attempts" ]; then
    echo "::warning::A repository rate-limited the build (HTTP 429). Retrying in ${delay}s, attempt $((attempt + 1)) of ${attempts}."
    sleep "$delay"
    delay=$((delay * 2))
  fi
done
exit "$status"
