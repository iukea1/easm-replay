#!/bin/sh
# Guided walkthrough of the replay lifecycle against the compose PostgreSQL.
# Uses only synthetic .test names and documentation IPs: no scanner runs, no target is contacted.
set -eu

EXAMPLES="${EXAMPLES:-/app/examples}"
TENANT="${TENANT:-demo-$(date +%s)}"   # fresh tenant per run, so the story is the same every time
RUN="tenants/$TENANT/runs/example/events"

easm_() { easm --tenant "$TENANT" "$@"; }
step()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
note()  { printf '\033[2m   %s\033[0m\n' "$*"; }
expect_refusal() {
  if out=$(easm_ "$@" 2>&1); then echo "UNEXPECTED: '$*' was accepted"; exit 1; fi
  printf '   refused: %s\n' "$(printf '%s\n' "$out" | tail -n 1)"
}

# Only the operator can create a tenant. The rest runs as easm_app, which sees this tenant and no other.
easm-admin tenant create "$TENANT" --if-missing >/dev/null
unset EASM_ADMIN_DATABASE_URL

step "1. Register immutable evidence (tenant: $TENANT)"
easm_ register "$EXAMPLES/events.jsonl" --key "$RUN/000001.jsonl.gz" >/dev/null
note "3 synthetic events stored as gzip JSONL, catalogued with SHA-256 and record count"

step "2. Build a projection from that evidence and promote it"
P1=$(easm_ start)
easm_ run "$P1" >/dev/null
easm_ summary "$P1"
easm_ promote "$P1" >/dev/null
note "projection $P1 is now the active inventory"

step "3. Replay the same evidence into a fresh projection"
P2=$(easm_ start)
easm_ run "$P2" >/dev/null
easm_ compare "$P2"
note "same pinned input + same pipeline version => identical result (added 0, removed 0)"

step "4. New evidence arrives while projection $P2 is waiting"
easm_ register "$EXAMPLES/late-evidence.jsonl" --key "$RUN/000002.jsonl.gz" >/dev/null
expect_refusal promote "$P2"
note "a candidate built before the new evidence is stale and cannot be promoted"

step "5. Catch up, then compare"
easm_ run "$P2" --catch-up >/dev/null
easm_ compare "$P2"

step "6. Quarantine gate"
expect_refusal promote "$P2"
note "the OPEN_TCP_PORT event is outside this normalizer's subset, so it was quarantined, not dropped"
note "after review an operator can run: easm --tenant $TENANT promote $P2 --allow-quarantine"

printf '\n\033[1;32mDone.\033[0m Browse the data: make psql (schema easm, tenant %s)\n' "$TENANT"
