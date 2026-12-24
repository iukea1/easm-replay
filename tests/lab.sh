#!/bin/bash
# End-to-end test with the real BBOT: a customer signs in, scans a throwaway lab twice with a planted change in
# between, and closes the finding. The lab's network has no way out, so no scan can leave this machine.
# Usage: tests/lab.sh    LAB_KEEP=1 leaves everything running, to look at it. Run it again to remove it.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
project=easm-lab-test
work="$(mktemp -d)"
base=http://127.0.0.1:58083
# Not the settings of a real installation, whatever this shell or .env say.
unset EVIDENCE_BUCKET EASM_ANALYST_URL EASM_ANALYST_MODEL EASM_TRUSTED_PROXIES EASM_OWNER_PASSWORD EASM_APP_PASSWORD \
    EASM_AUTH_PASSWORD EASM_WORKER_PASSWORD EASM_SCANNER_MEMORY COMPOSE_FILE COMPOSE_PROFILES
export EASM_DB_PORT=55473 EASM_WEB_PORT=58083 EASM_PUBLIC_URL=$base TENANT=labcorp
export EASM_SECRET_KEY="$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"

cat >"$work/override.yaml" <<END
x-app: &app { image: $project:app }
services:
  migrate: *app
  web: *app
  admin: *app
  easm: *app
  worker:
    image: $project:app
    environment: { EASM_LAB: "\${LAB_NETWORK:-}" }
  scanner: { image: "$project:scanner" }
networks:
  scan: { internal: true }
END
compose() {
    docker compose -p "$project" --env-file /dev/null --profile worker --profile admin \
        -f "$root/compose.yaml" -f "$work/override.yaml" "$@"
}
psql() { compose exec -T postgres psql -U easm -d easm -qAt -c "SET search_path=easm" -c "$1"; }

remove() { # only what carries this project's name
    docker rm -f $project-www $project-dev $project-staging $project-next >/dev/null 2>&1 || true
    compose down -v --remove-orphans --timeout 5 >/dev/null 2>&1 || true
    docker network rm $project-plain >/dev/null 2>&1 || true
    docker image rm $project:app $project:scanner >/dev/null 2>&1 || true
}
cleanup() {
    local code=$?
    if [ $code != 0 ]; then
        echo "== the end of the logs =="
        compose logs --no-color --tail 40 worker scanner web 2>&1 || true
    fi
    if [ "${LAB_KEEP:-}" = 1 ]; then
        echo "Still running: $base. Files: $work"
    else
        remove
        rm -rf "$work"
    fi
}
remove
trap cleanup EXIT

expect() { # description, command...
    local what="$1"
    shift
    if "$@" >"$work/last.txt" 2>&1; then echo "ok   $what"; else echo "FAIL $what"; tail -20 "$work/last.txt"; exit 1; fi
}
refute() { if "$@"; then return 1; fi; }

serve() { # name port host...
    local name="$1" port="$2" aliases=() host
    shift 2
    for host in "$@"; do aliases+=(--network-alias "$host"); done
    docker run -d --name "$project-$name" --network ${project}_scan "${aliases[@]}" --user 0 -v "$work/$name:/www:ro" \
        -w /www --entrypoint python $project:app -m http.server "$port" >/dev/null
}

cat >"$work/client.py" <<'END'
"""The browser's part: client.py METHOD PATH [JSON], or: client.py wait. Prints the answer."""
import http.cookiejar, json, pathlib, sys, time, urllib.request
here = pathlib.Path(__file__).parent
jar = http.cookiejar.LWPCookieJar(here / 'cookies')
if (here / 'cookies').exists():
    jar.load(ignore_discard=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
def ask(method, path, body=None):
    data = json.dumps(body or {}).encode() if method != 'GET' else None
    request = urllib.request.Request('http://127.0.0.1:58083' + path, data, {'Content-Type': 'application/json'}, method=method)
    try:
        with opener.open(request, timeout=60) as answer:
            jar.save(ignore_discard=True)
            return answer.read()
    except urllib.error.HTTPError as error:
        sys.exit(f'{error.code} {error.read().decode()}')
if sys.argv[1] == 'wait':
    for _ in range(1800):
        job = json.loads(ask('GET', '/api/tenants/labcorp/jobs?target=lab'))['job']
        if job['status'] not in ('queued', 'running'):
            print(json.dumps(job)); sys.exit()
        time.sleep(1)
    sys.exit('the job never ended')
sys.stdout.buffer.write(ask(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else None))
END
api() { python3 "$work/client.py" "$@"; }
at=/api/tenants/labcorp/targets/lab

holds() { # file, Python expression about `it`
    python3 -c 'import json, sys
it = json.load(open(sys.argv[1]))
found = eval(sys.argv[2])
sys.exit(0 if found else f"not so: {sys.argv[2]}\n{json.dumps(it)[:3000]}")' "$1" "$2"
}
scan() { # what the page does; the result is in $work/job.json and $work/state.json
    api POST $at/scan '{"profile": "standard"}' >/dev/null
    finish
}
finish() {
    api wait >"$work/job.json"
    api GET $at/state >"$work/state.json"
}

echo "== building =="
compose build web scanner >"$work/build.txt" 2>&1 || { tail -50 "$work/build.txt"; exit 1; }
# Everything a customer gets has to be in the image.
expect "the image has the pages, rules and profiles" docker run --rm --network none --entrypoint python $project:app -c "
from importlib import resources
for path in 'ui/index.html ui/app.js recon/kinds.yml recon/playbooks.yml recon/common_rules.yml scan/presets/full.yml'.split():
    assert resources.files('easm').joinpath(path).is_file(), path"

compose up -d --wait postgres >/dev/null 2>&1
compose run --rm migrate >/dev/null 2>&1
# The worker would download them. Nothing here talks to the internet.
psql "INSERT INTO public_lists(name, body) VALUES('intel', '{}'), ('ranges', '{}'), ('companies', '{}')"
compose up -d --wait web >/dev/null 2>&1
compose up -d --wait scanner >/dev/null 2>&1
export LAB_NETWORK="$(docker network inspect ${project}_scan --format '{{(index .IPAM.Config 0).Subnet}}')"
compose up -d --wait worker >/dev/null 2>&1

echo "== what the scanner can reach =="
scanner="$(compose ps -q scanner)"
inspect() { docker inspect "$scanner" --format "$1"; }
expect "it has no secrets in its environment" python3 -c "
import json, sys
names = {pair.split('=')[0] for pair in json.loads(sys.argv[1])}
known = 'PATH LANG LC_ALL PYTHON_VERSION PYTHON_SHA256 PIP_NO_CACHE_DIR PYTHONPATH PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED HOME EASM_SPOOL'
sys.exit(str(names - set(known.split())) if names - set(known.split()) else 0)" "$(inspect '{{json .Config.Env}}')"
expect "it has the spool and no other volume" test "$(inspect '{{range .Mounts}}{{.Destination}} {{end}}')" = "/spool "
expect "it has given up the right to change its network" compose exec -T scanner python -c "
import os
about = dict(line.split(':\t') for line in open('/proc/1/status') if ':\t' in line)
for kind in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):  # NET_RAW, SETPCAP and SETGID
    assert int(about[kind], 16) & ~(1 << 13 | 1 << 8 | 1 << 6) == 0, kind + about[kind]
assert about['NoNewPrivs'].strip() == '1'
assert not os.path.exists('/var/run/docker.sock') and not os.path.exists('/run/docker.sock')
for path in ('/x', '/opt/easm/x', '/spool/x'):
    try: open(path, 'w')
    except OSError: continue
    raise SystemExit('it can write to ' + path)"
cat >"$work/reach.py" <<'END'
import socket, sys
for place in sys.argv[1:]:
    host, port = place.rsplit(':', 1)
    for card in (b'', b'eth0'):  # a socket that is bound to the network card ignores the routes
        try:
            with socket.socket() as s:
                s.settimeout(3)
                if card:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, card)
                s.connect((host, int(port)))
        except OSError:
            continue
        sys.exit(f'it reaches {place} {card.decode()}')
END
address() { docker inspect "$(compose ps -q "$1")" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'; }
for _ in $(seq 30); do test -n "$(address web)" && break; sleep 1; done
inner=("postgres:5432" "web:8080" "$(address postgres):5432" "$(address web):8080")
inside() { docker exec -i "$1" python - "${@:2}" <"$work/reach.py"; }
expect "it can't reach the database or the web service" inside "$scanner" "${inner[@]}"
# A real installation's scan network has a way out. It must not lead to the others or to this computer.
docker network create $project-plain >/dev/null
fenced() { # network, places: like the scanner
    docker run --rm -i --platform linux/amd64 --network "$1" --cap-drop ALL --cap-add NET_ADMIN --cap-add SETPCAP --cap-add SETGID \
        --cap-add NET_RAW --security-opt no-new-privileges $project:scanner python - "${@:2}" <"$work/reach.py"
}
open_() { docker run --rm -i --network "$1" --entrypoint python $project:app - "${@:2}" <"$work/reach.py"; }
gateway="$(docker network inspect $project-plain --format '{{(index .IPAM.Config 0).Gateway}}')"
others=("${inner[@]}" host.docker.internal:58083 192.168.65.254:58083 "$gateway:58083" 169.254.169.254:80)
expect "nor through a network that has a way out" fenced $project-plain "${others[@]}"
expect "the test itself works: without the fence they answer" refute open_ ${project}_default "${inner[@]}"
docker run -d --name $project-next --network $project-plain --entrypoint python $project:app -m http.server 8000 >/dev/null
next="$(docker inspect $project-next --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
expect "nor its neighbours" fenced $project-plain "$next:8000"
expect "no fence, no scanner" refute docker run --rm --platform linux/amd64 --network $project-plain --cap-drop ALL \
    $project:scanner true

echo "== a customer =="
compose run --rm -T admin tenant create labcorp >/dev/null 2>&1
link="$(compose run --rm -T admin invite labcorp owner@lab.test 2>/dev/null)"
api POST /api/auth/invitations/accept "{\"token\": \"${link##*/}\", \"name\": \"Lab Owner\", \"password\": \"correct horse battery\"}" >/dev/null
api POST /api/tenants/labcorp/targets '{"id": "lab", "description": "Local test lab", "kind": "owned", "permission":
    {"authorization": {"granted_by": "You, on your own machine", "expires": "2099-12-31"}, "targets": ["lab.test"]}}' >/dev/null
expect "without proof nothing is scanned" refute api POST $at/scan '{"profile": "standard"}'
compose run --rm -T admin target approve labcorp lab.test >/dev/null 2>&1

mkdir -p "$work/www" "$work/dev" "$work/staging/.git"
echo '<title>Lab home</title><h1>Lab home</h1><a href="http://dev.lab.test:8080/">dev</a>' >"$work/www/index.html"
echo '<title>Lab dev Jenkins</title><h1>Development server</h1>' >"$work/dev/index.html"
serve www 80 lab.test www.lab.test
serve dev 8080 dev.lab.test
expect "the lab has no way out" inside $project-www 1.1.1.1:443 8.8.8.8:53

echo "== the first scan =="
scan
expect "the first scan is done" holds "$work/job.json" "it['status'] == 'done' and it['run'] and it['found']['sites'] >= 2"
expect "it is shown at once" holds "$work/state.json" "{'lab.test', 'dev.lab.test'} <= {a['host'] for a in it['assets']}"
sleep 15
expect "the next scan gets a new, empty scanner" compose exec -T scanner sh -c \
    'test ! -e /home/scan/.config/bbot/secrets.yml && test ! -e /home/scan/.bbot/scans && test -z "$(ls /spool)"'

echo "== planting a forgotten staging server =="
echo '<title>Lab staging</title><h1>Staging, do not index</h1>' >"$work/staging/index.html"
printf '[core]\n\trepositoryformatversion = 0\n' >"$work/staging/.git/config"
serve staging 8081 staging.lab.test vpn.lab.test
# Nothing links to vpn.lab.test, so only a person can know about it.
api POST $at/assets '{"hosts": ["vpn.lab.test"], "mine": "yes", "tags": ["Berlin"]}' >/dev/null
echo '<a href="http://staging.lab.test:8081/">staging</a>' >>"$work/www/index.html"

# This time as the operator does it, with make scan.
compose run --rm -T -e TARGET=lab -e PROFILE=standard --entrypoint python admin /app/scripts/scan.py >"$work/scan.txt" 2>&1 ||
    { cat "$work/scan.txt"; exit 1; }
finish

echo "== checks =="
expect "make scan follows the job" grep -q '^Done: lab.standard' "$work/scan.txt"
expect "new host is reported" holds "$work/state.json" "'staging.lab.test' in {a['host'] for a in it['assets']}"
expect "exposed .git folder is an issue" holds "$work/state.json" \
    "any('staging.lab.test:8081/.git' in i['place'] and i['status'] == 'open' for i in it['issues'])"
expect "a confirmed asset is scanned although nothing links to it" holds "$work/state.json" \
    "any(a['host'] == 'vpn.lab.test' and a['last_seen'] for a in it['assets'])"
expect "an asset that became a seed keeps its history" holds "$work/state.json" \
    "any(s['module'] == 'excavate' for a in it['assets'] if a['host'] == 'dev.lab.test' for s in a['path'])"
run="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["run"])' "$work/job.json")"
psql "SELECT path FROM evidence_objects WHERE run='$run'" >"$work/files.txt"
expect "logs, results of our checks and screenshots are kept" sh -c \
    "grep -q '^console.log' '$work/files.txt' && grep -q '^scan.log' '$work/files.txt' && grep -q '^kit.json' '$work/files.txt' && grep -q '^gowitness/screenshots/' '$work/files.txt'"
shot="$(grep '^gowitness/screenshots/' "$work/files.txt" | head -1)"
shot="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$shot")"
api GET "$at/shots/$run/$shot" >"$work/shot"
expect "a screenshot can be opened" python3 -c "
import sys
assert open(sys.argv[1], 'rb').read(4).startswith((b'\xff\xd8\xff', b'\x89PNG'))" "$work/shot"

echo "== against a list of known hosts =="
# www.lab.test answers, but nothing leads to it. A person named vpn.lab.test, so finding it is no merit.
for host in lab.test www.lab.test dev.lab.test staging.lab.test vpn.lab.test; do
    echo "{\"host\": \"$host\", \"answer\": \"yes\", \"source\": \"lab.sh\"}"
done >"$work/known.jsonl"
coverage() { compose run --rm -T --entrypoint python easm /app/scripts/coverage.py --tenant labcorp --target lab "$@" - <"$work/known.jsonl"; }
coverage 2>"$work/coverage.txt" || { cat "$work/coverage.txt"; exit 1; }
coverage --json >"$work/coverage.json" 2>/dev/null
expect "found, given and missed hosts are told apart" holds "$work/coverage.json" \
    "[[row['host'] for row in it[part]] for part in ('found', 'given', 'missed', 'not_allowed', 'review')] == [['dev.lab.test', 'staging.lab.test'], ['lab.test', 'vpn.lab.test'], ['www.lab.test'], [], []]"

echo "== closing the finding =="
issue_of() { python3 -c "import json, sys; print(next(i['id'] for i in json.load(open(sys.argv[1]))['issues'] if $1))" "$work/state.json"; }
answer() { # expected result, and the status the issue has afterwards
    api POST $at/issues/$issue/verify >/dev/null && finish &&
        holds "$work/job.json" "it['status'] == 'done'" &&
        holds "$work/state.json" "any(i['id'] == '$issue' and i['last_check']['result'] == '$1' and i['status'] == '$2' for i in it['issues'])"
}
issue="$(issue_of "'.git' in i['place'] and i['status'] == 'open'")"
expect "the open folder is still there" answer still-there open
docker stop -t 1 $project-staging >/dev/null
expect "a stopped server is no proof of a fix" answer unreachable open
rm -r "$work/staging/.git"
docker start $project-staging >/dev/null
expect "the removed folder is proven fixed" answer gone fixed

echo "== an exposure rule =="
issue="$(issue_of "i['module'] == 'rule-admin-tool' and i['status'] == 'open'")"
expect "the admin tool still breaks the rule" answer still-there open
echo '<title>Lab dev</title><h1>Development server</h1>' >"$work/dev/index.html"
expect "without it, the rule is proven kept" answer gone fixed

echo "== an asset that is not ours =="
echo '<title>Lab staging</title><h1>Staging, do not index</h1>' >"$work/staging/index.html"
mkdir -p "$work/staging/.git"
printf '[core]\n\trepositoryformatversion = 0\n' >"$work/staging/.git/config"
scan
expect "the folder is back" holds "$work/state.json" "any('staging.lab.test:8081/.git' in i['place'] and i['status'] == 'open' for i in it['issues'])"
api POST $at/assets '{"hosts": ["staging.lab.test"], "mine": "no"}' >/dev/null
asked="$(docker logs $project-staging 2>&1 | wc -l)"
scan
expect "the next scan is done" holds "$work/job.json" "it['status'] == 'done'"
expect "it never asked a server that is not ours" test "$(docker logs $project-staging 2>&1 | wc -l)" = "$asked"
expect "it says what it left out" holds "$work/state.json" "it['scans'][0]['left_out'] == {'count': 1, 'hosts': ['staging.lab.test']}"
expect "the issue there is neither gone nor fixed" holds "$work/state.json" \
    "any('staging.lab.test:8081/.git' in i['place'] and i['status'] == 'unseen' for i in it['issues'])"
api POST $at/assets '{"hosts": ["staging.lab.test"], "mine": ""}' >/dev/null

echo "== the emergency stop =="
kept="$(psql "SELECT count(*) FROM scan_runs WHERE purpose='scan'")"
api POST $at/scan '{"profile": "standard"}' >/dev/null
for _ in $(seq 120); do compose exec -T scanner pgrep -f 'easm.scan.bounded' >/dev/null 2>&1 && break; sleep 1; done
expect "BBOT runs without any capability" compose exec -T scanner sh -c \
    'grep -q "^CapBnd:.0*$" "/proc/$(pgrep -f easm.scan.bounded | head -1)/status"'
expect "and without the group that opens the spool" compose exec -T scanner sh -c \
    'status="/proc/$(pgrep -f easm.scan.bounded | head -1)/status"; grep -q "^Gid:.0.0.0.0$" "$status" && ! grep "^Groups:.*[0-9]" "$status"'
cat >"$work/peek.py" <<'END'
import glob, os
def refused(what, call):
    try: call()
    except PermissionError: return
    raise SystemExit('a tool can ' + what)
def commands():
    for p in glob.glob('/proc/[0-9]*/cmdline'):
        try: yield open(p).read().split('\0')
        except OSError: pass  # it ended in the meantime
command = next(c for c in commands() if '--box' in c)
box = command[command.index('--box') + 1]
refused('list the jobs', lambda: os.listdir('/spool'))
refused('list its own job', lambda: os.listdir(os.path.dirname(box)))
refused('answer for the scanner', lambda: open(os.path.dirname(box) + '/result.json', 'w'))
refused('replace the box', lambda: os.rename(box, box + '2'))
refused('hold the lock of the worker', lambda: open('/spool/.worker.lock'))
refused('take the group back', lambda: os.setgid(10001))
END
expect "a tool can't see or answer other jobs" compose exec -T scanner sh -c \
    'exec setpriv --regid=0 --clear-groups --bounding-set=-all python -' <"$work/peek.py"
sleep 5
began=$SECONDS
api POST /api/tenants/labcorp/stop '{"target": "lab"}' >/dev/null
finish
expect "a stop ends the scan (after $((SECONDS - began)) s)" test $((SECONDS - began)) -lt 30
expect "and says who did it" holds "$work/job.json" "it['status'] == 'stopped' and 'owner@lab.test' in it['error']"
sleep 2
expect "no BBOT is left" refute compose exec -T scanner pgrep -f 'easm.scan.bounded'
expect "the stopped scan left nothing" test "$(psql "SELECT count(*) FROM scan_runs WHERE purpose='scan'")" = "$kept"

echo "== the page =="
api GET $at/export/report.html >"$work/report.html"
expect "the report is written" grep -q '</html>' "$work/report.html"
expect "the page opens" sh -c "curl -fsS --noproxy '*' $base/ | grep -qi '<html'"
expect "nobody else gets in" test "$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' $base$at/state)" = 401
echo "Lab passed."
