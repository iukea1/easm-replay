#!/bin/sh
# Scan -> immutable evidence -> candidate projection. Promotion stays a manual, reviewed step.
set -eu

TENANT="${TENANT:-homelab}"
PRESETS="${BBOT_PRESETS-subdomain-enum}"
EXTRA="${BBOT_ARGS:-}"
CHUNK="${CHUNK_RECORDS:-5000}"
# Two scans can start in the same second, and BBOT adds to an output file that is already there.
RUN="$(date -u +%Y%m%dT%H%M%SZ)-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
SCANS="/scans/$TENANT"
EVIDENCE_UID=10001   # the runtime easm image's user, so `docker compose run easm` can read and extend the store

step() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

targets=/tmp/targets.txt
[ -f /config/targets.txt ] && grep -vE '^[[:space:]]*(#|$)' /config/targets.txt > "$targets" || : > "$targets"
if [ ! -s "$targets" ]; then
  echo "No targets. Copy config/targets.example.txt to config/targets.txt and list domains you own or are authorized to test."
  exit 2
fi

# The results can only be registered for a tenant that exists, and this container cannot create one.
# Find out before the scan, not after it.
easm --tenant "$TENANT" summary 0 >/dev/null || {
  echo "Cannot work on tenant '$TENANT'. To create it: make tenant TENANT=$TENANT"
  exit 2
}

set -- -t "$targets" -n "$RUN" -o "$SCANS" -y
presets="$PRESETS"
[ -f /config/secrets.yml ] && presets="$presets /config/secrets.yml"
[ -n "$presets" ] && set -- "$@" -p $presets
if [ -f /config/blacklist.txt ] && grep -qvE '^[[:space:]]*(#|$)' /config/blacklist.txt; then
  grep -vE '^[[:space:]]*(#|$)' /config/blacklist.txt > /tmp/blacklist.txt
  set -- "$@" -b /tmp/blacklist.txt
fi

step "1. BBOT scan $RUN (tenant: $TENANT)"
printf '   bbot %s in container %s\n' "$(bbot --version 2>/dev/null | tail -n 1)" "$(hostname)"
printf '   targets: %s\n   presets: %s\n' "$(tr '\n' ' ' < "$targets")" "${PRESETS:-none}"
# shellcheck disable=SC2086  # BBOT_ARGS is intentionally word-split
bbot "$@" $EXTRA

out="$SCANS/$RUN/output.json"
[ -s "$out" ] || { echo "BBOT produced no events ($out)"; exit 1; }

step "2. Register raw BBOT events as immutable evidence"
mkdir -p "/tmp/chunks/$RUN"
split -l "$CHUNK" -d -a 6 "$out" "/tmp/chunks/$RUN/"
n=0
for f in /tmp/chunks/"$RUN"/*; do
  n=$((n + 1))
  key=$(printf 'tenants/%s/runs/%s/events/%06d.jsonl.gz' "$TENANT" "$RUN" "$n")
  easm --tenant "$TENANT" register "$f" --key "$key" >/dev/null
  printf '   %s (%s events)\n' "$key" "$(wc -l < "$f" | tr -d ' ')"
done
chown -R "$EVIDENCE_UID:$EVIDENCE_UID" /data/evidence

step "3. Build a candidate projection"
P=$(easm --tenant "$TENANT" start)
easm --tenant "$TENANT" run "$P" >/dev/null
easm --tenant "$TENANT" compare "$P"

printf '\nCandidate projection: %s\nReview the comparison above, then promote it:\n  make promote TENANT=%s P=%s\n' "$P" "$TENANT" "$P"
