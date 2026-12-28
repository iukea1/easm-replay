#!/bin/bash
# End-to-end test with the real BBOT: two customers sign in and scan a throwaway lab, each a part of it. One gets a
# planted change between two scans and closes the finding, the other breaks a rule, disowns a server and pulls the
# emergency stop. At the end a module breaks. The lab's network has no way out, so no scan can leave this machine.
# Usage: tests/lab.sh    LAB_KEEP=1 leaves everything running, to look at it. Run it again to remove it.
#
# Every worktree has a lab of its own, named after its folder, so several can run at the same time. Each run first
# removes what the last one in this folder left, and labs whose folder is gone.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
project="easm-lab-$(python3 -c 'import hashlib, os, sys; print(hashlib.sha256(os.fsencode(sys.argv[1])).hexdigest()[:8])' "$root")"
work="$(mktemp -d)"
# Not the settings of a real installation, whatever this shell or .env say.
unset EVIDENCE_BUCKET EASM_ANALYST_URL EASM_ANALYST_MODEL EASM_TRUSTED_PROXIES EASM_OWNER_PASSWORD EASM_APP_PASSWORD \
    EASM_AUTH_PASSWORD EASM_WORKER_PASSWORD EASM_SCANNER_MEMORY COMPOSE_FILE COMPOSE_PROFILES TENANT
export EASM_SECRET_KEY="$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
export LAB_ROOT="$root" LAB_PROJECT="$project" LAB_FILES="$work"

# Two pairs of worker and scanner, so that the customers don't wait for each other. The label says whose lab it is.
cat >"$work/override.yaml" <<'END'
x-lab: &lab { easm.lab: "${LAB_ROOT}" }
x-app: &app { image: "${LAB_PROJECT}:app", labels: *lab }
x-worker: &worker
  <<: *app
  environment: { EASM_LAB: "${LAB_NETWORK:-}" }
x-scanner: &scanner { image: "${LAB_PROJECT}:scanner", labels: *lab }
x-site: &site
  <<: *app
  profiles: [lab]
  init: true
  user: "0"
  working_dir: /www
  entrypoint: [python, -m, http.server]
services:
  postgres: { labels: *lab, ports: !reset [] }
  migrate: *app
  web: *app
  admin: *app
  easm: *app
  worker: *worker
  scanner: *scanner
  worker2:
    <<: *worker
    extends: { file: "${LAB_ROOT}/compose.yaml", service: worker }
    volumes: !override ["evidence:/data/evidence", "spool2:/spool"]
  scanner2:
    <<: *scanner
    extends: { file: "${LAB_ROOT}/compose.yaml", service: scanner }
    volumes: !override ["spool2:/spool"]
  www:
    <<: *site
    command: ["80"]
    volumes: ["${LAB_FILES}/www:/www:ro"]
    networks: { scan: { aliases: [lab.test, www.lab.test] } }
  dev:
    <<: *site
    command: ["8080"]
    volumes: ["${LAB_FILES}/dev:/www:ro"]
    networks: { scan: { aliases: [dev.lab.test] } }
  staging:
    <<: *site
    command: ["8081"]
    volumes: ["${LAB_FILES}/staging:/www:ro"]
    networks: { scan: { aliases: [staging.lab.test, vpn.lab.test] } }
  shop:
    <<: *site
    command: ["80"]
    volumes: ["${LAB_FILES}/shop:/www:ro"]
    networks: { scan: { aliases: [shop.test] } }
  tool:
    <<: *site
    command: ["8080"]
    volumes: ["${LAB_FILES}/tool:/www:ro"]
    networks: { scan: { aliases: [tool.shop.test] } }
  old:
    <<: *site
    command: ["8081"]
    volumes: ["${LAB_FILES}/old:/www:ro"]
    networks: { scan: { aliases: [old.shop.test] } }
  secure:
    <<: *site
    entrypoint: [python, /www/serve.py]
    volumes: ["${LAB_FILES}/secure:/www:ro"]
    networks: { scan: { aliases: [secure.shop.test, shy.shop.test] } }
  next: # not part of the lab: a stranger in a network that has a way out
    <<: *site
    command: ["8000"]
    networks: [plain]
volumes:
  pgdata: { labels: *lab }
  evidence: { labels: *lab }
  spool: { labels: *lab }
  spool2: { labels: *lab }
networks:
  default: { labels: *lab }
  scan: { internal: true, labels: *lab }
  plain: { labels: *lab }
END
compose() {
    docker compose -p "$project" --env-file /dev/null --profile worker --profile admin --profile cli --profile lab \
        -f "$root/compose.yaml" -f "$work/override.yaml" "$@"
}
once() { compose run --rm --no-deps -T "$@"; } # what runs and exits. The database is up already
psql() { compose exec -T postgres psql -U easm -d easm -qAt -c "SET search_path=easm" -c "$1"; }

remove() { # everything of one lab, and only that. The volumes go last: they tell whose lab it was, see `abandoned`
    local mine="label=com.docker.compose.project=$1" ids
    for _ in 1 2 3; do # what is just being removed by itself can't be removed by us, but still holds the network
        ids="$(docker ps -aq --filter "$mine")"
        test -n "$ids" || break
        docker rm -f -v $ids >/dev/null 2>&1 || sleep 1
    done
    docker image rm "$1:app" "$1:scanner" >/dev/null 2>&1 || true
    ids="$(docker network ls -q --filter "$mine")"
    test -z "$ids" || docker network rm $ids >/dev/null 2>&1 || true
    ids="$(docker volume ls -q --filter "$mine")"
    test -z "$ids" || docker volume rm $ids >/dev/null 2>&1 || true
}
abandoned() { # the names of labs whose folder is gone. One that we may not see is not gone
    local about='{{.Label "com.docker.compose.project"}} {{.Label "easm.lab"}}' kind
    for kind in "ps -a" "volume ls" "network ls"; do
        docker $kind --filter label=easm.lab --format "$about"
    done | python3 -c '
import os, re, sys
for name, folder in sorted({tuple(line.rstrip("\n").split(" ", 1)) for line in sys.stdin}):
    try:
        os.stat(folder)
    except FileNotFoundError:
        if re.fullmatch("easm-lab-[0-9a-f]{8}", name) and os.path.isabs(folder):
            print(name)
    except OSError:
        pass'
}
cleanup() {
    local code=$?
    trap - EXIT
    kill $(jobs -p) 2>/dev/null && wait || true
    if [ $code != 0 ]; then
        echo "== the end of the logs =="
        compose logs --no-color --tail 40 worker worker2 scanner scanner2 2>&1 || true
        compose logs --no-color web 2>&1 | grep -v '/jobs?target=lab HTTP/1.1" 200' | tail -40 || true
    fi
    if [ "${LAB_KEEP:-}" = 1 ]; then
        echo "Still running: ${LAB_URL:-nothing}. Files: $work"
    else
        remove "$project"
        rm -rf "$work"
    fi
    exit $code
}
trap cleanup EXIT
remove "$project"
for name in $(abandoned); do
    echo "removing $name, whose folder is gone"
    remove "$name"
done

step() { echo "== $1 (after $SECONDS s) =="; }
expect() { # description, command...
    local what="$1" last="$work/last-${TENANT:-}.txt"
    shift
    if "$@" >"$last" 2>&1; then echo "ok   $what"; else echo "FAIL $what"; tail -20 "$last"; exit 1; fi
}
refute() { if "$@"; then return 1; fi; }
eventually() { # seconds, command...: wait for something that has to happen
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        if [ $SECONDS -ge $end ]; then return 1; fi
        sleep 0.2
    done
}
later() { # name, command...: run it beside the rest. `settled name` waits for it, and fails if it did
    local name="$1"
    shift
    "$@" >"$work/$name.out" 2>&1 &
    echo $! >"$work/$name.pid"
}
settled() {
    local code=0
    wait "$(cat "$work/$1.pid")" || code=$?
    cat "$work/$1.out"
    return $code
}
must() { # name: nothing to check, but the rest needs it
    settled "$1" >"$work/must.txt" 2>&1 || { tail -50 "$work/must.txt"; exit 1; }
}

cat >"$work/client.py" <<'END'
"""The browser's part: client.py METHOD PATH [JSON], or: client.py wait. Prints the answer."""
import http.cookiejar, json, os, pathlib, sys, time, urllib.request
cookies = pathlib.Path(os.environ['LAB_FILES'], os.environ['TENANT'], 'cookies')
jar = http.cookiejar.LWPCookieJar(cookies)
if cookies.exists():
    jar.load(ignore_discard=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
def ask(method, path, body=None):
    data = json.dumps(body or {}).encode() if method != 'GET' else None
    request = urllib.request.Request(os.environ['LAB_URL'] + path, data, {'Content-Type': 'application/json'}, method=method)
    try:
        with opener.open(request, timeout=60) as answer:
            jar.save(ignore_discard=True)
            return answer.read()
    except urllib.error.HTTPError as error:
        sys.exit(f'{error.code} {error.read().decode()}')
if sys.argv[1] == 'wait':
    end = time.monotonic() + 1800
    while time.monotonic() < end:
        job = json.loads(ask('GET', f"/api/tenants/{os.environ['TENANT']}/jobs?target=lab"))['job']
        if job['status'] not in ('queued', 'running'):
            print(json.dumps(job)); sys.exit()
        time.sleep(0.2)
    sys.exit('the job never ended')
sys.stdout.buffer.write(ask(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else None))
END
api() { python3 "$work/client.py" "$@"; }

customer() { # everything from here on is done by, and to, this customer
    export TENANT="$1"
    at=/api/tenants/$1/targets/lab files="$work/$1"
    job="$files/job.json" state="$files/state.json"
    mkdir -p "$files"
}
together() { # a function for labcorp, and one for shopcorp. Both run at the same time
    local one two code=0
    ( (customer labcorp; "$1") | while IFS= read -r line; do echo "labcorp   $line"; done) &
    one=$!
    ( (customer shopcorp; "$2") | while IFS= read -r line; do echo "shopcorp  $line"; done) &
    two=$!
    wait $one || { code=1; echo "labcorp broke off"; }
    wait $two || { code=1; echo "shopcorp broke off"; }
    if [ $code != 0 ]; then exit 1; fi
}

holds() { # file, Python expression about `it`
    python3 -c 'import json, sys
it = json.load(open(sys.argv[1]))
found = eval(sys.argv[2])
sys.exit(0 if found else f"not so: {sys.argv[2]}\n{json.dumps(it)[:3000]}")' "$1" "$2"
}
scan() { # what the page does; the result is in $job and $state
    api POST $at/scan '{"profile": "standard"}' >/dev/null
    finish
}
finish() {
    api wait >"$job"
    api GET $at/state >"$state"
}
scanner_of_job() { # the container that has, or had, the customer's last job
    local attempt container
    attempt="$(psql "SELECT attempt FROM scan_jobs WHERE tenant='$TENANT' ORDER BY created_at DESC LIMIT 1")"
    test -n "$attempt" || return 1
    for container in "$scanner" "$scanner2"; do
        case "$(docker logs "$container" 2>&1)" in *"working on $attempt"*) echo "$container $attempt"; return ;; esac
    done
    return 1
}

step building
later database compose up -d --wait postgres
compose build web scanner >"$work/build.txt" 2>&1 || { tail -50 "$work/build.txt"; exit 1; }

step "starting it"
mkdir -p "$work/www" "$work/dev" "$work/staging/.git" "$work/shop" "$work/tool" "$work/old/.git" "$work/secure"
page() { echo "<title>$2</title><h1>$3</h1>${4:-}" >"$work/$1/index.html"; }
git_folder() { mkdir -p "$work/$1/.git" && printf '[core]\n\trepositoryformatversion = 0\n' >"$work/$1/.git/config"; }
page www "Lab home" "Lab home" '<a href="http://dev.lab.test:8080/">dev</a>'
page dev "Lab dev Jenkins" "Development server"
page shop "Shop" "Shop" '<a href="http://tool.shop.test:8080/">tool</a> <a href="http://old.shop.test:8081/">old</a>
    <a href="https://secure.shop.test/">secure</a> <a href="https://shy.shop.test/">shy</a>'
page tool "Shop Jenkins" "Build server"
page old "Old shop" "Old shop, do not index"
git_folder old
openssl req -x509 -newkey rsa:2048 -nodes -days 40 -subj /CN=secure.shop.test -keyout "$work/secure/key.pem" \
    -out "$work/secure/cert.pem" 2>/dev/null
cat >"$work/secure/serve.py" <<'END'
"""A page over TLS. shy.shop.test only answers who offers ALPN, as browsers and BBOT do and our certificate check doesn't."""
import socket, ssl, threading
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('/www/cert.pem', '/www/key.pem')
def answer(client):
    with client:
        client.settimeout(10)
        try:
            hello = client.recv(4096, socket.MSG_PEEK)
            if b'shy.shop.test' in hello and b'http/1.1' not in hello:
                return
            with context.wrap_socket(client, server_side=True) as safe:
                safe.recv(4096)
                page = b'<title>Safe</title>'
                safe.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s' % (len(page), page))
        except OSError:
            pass
with socket.create_server(('', 443)) as server:
    while True:
        threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()
END
# Everything a customer gets has to be in the image.
later image docker run --rm --network none --entrypoint python $project:app -c "
from importlib import resources
for path in 'ui/index.html ui/app.js recon/kinds.yml recon/playbooks.yml recon/common_rules.yml scan/presets/full.yml'.split():
    assert resources.files('easm').joinpath(path).is_file(), path"
later lab compose up -d --no-deps scanner scanner2 www dev shop tool old secure next
must database
once migrate >"$work/migrate.txt" 2>&1 || { cat "$work/migrate.txt"; exit 1; }
# The worker would download them. Nothing here talks to the internet.
psql "INSERT INTO public_lists(name, body) VALUES('intel', '{}'), ('ranges', '{}'), ('companies', '{}')"
must lab
# A free port. Each folder starts to look in another place. Those above 32767 can be taken by any outgoing connection.
port="$(python3 -c '
import socket, sys
for n in range(10000):
    port = 20000 + (int(sys.argv[1], 16) + n) % 10000
    with socket.socket() as s:
        try: s.bind(("127.0.0.1", port))
        except OSError: continue
    print(port)
    break' "${project##*-}")"
export EASM_WEB_PORT=$port LAB_URL=http://127.0.0.1:$port EASM_PUBLIC_URL=http://127.0.0.1:$port
export LAB_NETWORK="$(docker network inspect ${project}_scan --format '{{(index .IPAM.Config 0).Subnet}}')"
compose up -d --no-deps web worker worker2 >"$work/up.txt" 2>&1 || { cat "$work/up.txt"; exit 1; }
expect "the image has the pages, rules and profiles" settled image

step "what the scanner can reach"
scanner="$(compose ps -q scanner)" scanner2="$(compose ps -q scanner2)"
inspect() { docker inspect "$scanner" --format "$1"; }
expect "it has no secrets in its environment" python3 -c "
import json, sys
names = {pair.split('=')[0] for pair in json.loads(sys.argv[1])}
known = 'PATH LANG LC_ALL PYTHON_VERSION PYTHON_SHA256 PIP_NO_CACHE_DIR PYTHONPATH PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED HOME EASM_SPOOL'
sys.exit(str(names - set(known.split())) if names - set(known.split()) else 0)" "$(inspect '{{json .Config.Env}}')"
expect "it has the spool and no other volume" test "$(inspect '{{range .Mounts}}{{.Destination}} {{end}}')" = "/spool "
expect "it has given up the right to change its network" docker exec "$scanner" python -c "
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
"""Fails if a place answers, or with `all`, if one doesn't."""
import concurrent.futures, socket, sys
def reaches(place, card):
    host, port = place.rsplit(':', 1)
    try:
        with socket.socket() as s:
            s.settimeout(3)
            if card:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, card)
            s.connect((host, int(port)))
    except OSError:
        return None
    return f'it reaches {place} {card.decode()}'.strip()
everyone, places = sys.argv[1] == 'all', sys.argv[2:]
cards = (b'',) if everyone else (b'', b'eth0')  # a socket that is bound to the network card ignores the routes
with concurrent.futures.ThreadPoolExecutor(64) as pool:
    found = list(filter(None, pool.map(lambda way: reaches(*way), [(p, c) for p in places for c in cards])))
print('\n'.join(found))
sys.exit(len(found) != len(places) if everyone else len(found) > 0)
END
address() { docker inspect "$(compose ps -q "$1")" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'; }
has_address() { test -n "$(address "$1")"; }
for name in web next; do eventually 30 has_address $name; done
inner=("postgres:5432" "web:8080" "$(address postgres):5432" "$(address web):8080")
inside() { docker exec -i "$1" python - none "${@:2}" <"$work/reach.py"; }
# A real installation's scan network has a way out. It must not lead to the others or to this computer.
fenced() { # places: like the scanner
    docker run --rm -i --platform linux/amd64 --network ${project}_plain --cap-drop ALL --cap-add NET_ADMIN --cap-add SETPCAP \
        --cap-add SETGID --cap-add NET_RAW --security-opt no-new-privileges $project:scanner python - none "$@" <"$work/reach.py"
}
unfenced() { # network, places
    docker run --rm -i --network "${project}_$1" --entrypoint python $project:app - all "${@:2}" <"$work/reach.py"
}
gateway="$(docker network inspect ${project}_plain --format '{{(index .IPAM.Config 0).Gateway}}')"
next="$(address next):8000"
export TENANT=labcorp
expect "the web service answers" eventually 60 curl -fsS --noproxy '*' "$LAB_URL/healthz"
later inner inside "$scanner" "${inner[@]}"
later others fenced "${inner[@]}" host.docker.internal:$port 192.168.65.254:$port "$gateway:$port" 169.254.169.254:80
later neighbours fenced "$next"
later open unfenced default "${inner[@]}"
later stranger unfenced plain "$next"
later unprotected docker run --rm --platform linux/amd64 --network ${project}_plain --cap-drop ALL $project:scanner true
later out inside "$(compose ps -q www)" 1.1.1.1:443 8.8.8.8:53
expect "it can't reach the database or the web service" settled inner
expect "nor through a network that has a way out" settled others
expect "the test itself works: without the fence they answer" settled open
expect "nor its neighbours" settled neighbours
expect "who also answer without the fence" settled stranger
expect "no fence, no scanner" refute settled unprotected
expect "the lab has no way out" settled out

step "two customers"
arrive() { # domain
    local link
    once admin tenant create "$TENANT" >/dev/null 2>&1
    link="$(once admin invite "$TENANT" "owner@$1" 2>/dev/null)"
    api POST /api/auth/invitations/accept "{\"token\": \"${link##*/}\", \"name\": \"Lab Owner\", \"password\": \"correct horse battery\"}" >/dev/null
    api POST /api/tenants/$TENANT/targets '{"id": "lab", "description": "Local test lab", "kind": "owned", "permission":
        {"authorization": {"granted_by": "You, on your own machine", "expires": "2099-12-31"}, "targets": ["'"$1"'"]}}' >/dev/null
    expect "without proof nothing is scanned" refused "no proof yet" POST $at/scan '{"profile": "standard"}'
    once admin target approve "$TENANT" "$1" >/dev/null 2>&1
}
refused() { # why, request
    local why="$1"
    shift
    if api "$@" >"$files/refused.txt" 2>&1; then return 1; fi
    cat "$files/refused.txt"
    grep -q "$why" "$files/refused.txt"
}
lab_arrives() { arrive lab.test; }
shop_arrives() { arrive shop.test; }
together lab_arrives shop_arrives

step "the first scans"
renewed() { # container, attempt: it did that job, and the next one finds nothing of it
    again() { case "$(docker logs "$1" 2>&1)" in *"finished $2"*"waiting for a job"*) ;; *) return 1 ;; esac; }
    eventually 60 again "$1" "$2" || { echo "it did not start again after $2"; return 1; }
    # Worker and scanner empty the spool together, each its part.
    docker exec "$1" sh -c 'test ! -e /home/scan/.config/bbot/secrets.yml && test ! -e /home/scan/.bbot/scans || exit 1
        for _ in $(seq 75); do test -z "$(ls /spool)" && exit; sleep 0.2; done; ls /spool; exit 1'
}
first_scan() { # hosts
    scan
    expect "the first scan is done" holds "$job" "it['status'] == 'done' and it['run'] and it['found']['sites'] >= 2"
    expect "it is shown at once" holds "$state" "$1 <= {a['host'] for a in it['assets']}"
    expect "the next scan gets a new, empty scanner" renewed $(scanner_of_job)
}
lab_scans() { first_scan "{'lab.test', 'dev.lab.test'}"; }
shop_scans() {
    first_scan "{'shop.test', 'tool.shop.test', 'old.shop.test'}"
    api GET "$at/services?limit=200" >"$files/services.json"
    expect "a certificate shows its end" holds "$files/services.json" \
        "[(r['tls']['state'], r['tls']['not_after'][:2]) for r in it['rows'] if (r['host'], r['port']) == ('secure.shop.test', 443)] == [('read', '20')]"
    expect "a place that gave none is not read, which isn't the same as not encrypted" holds "$files/services.json" \
        "{r['host']: r['tls']['state'] for r in it['rows'] if r['host'] in ('shop.test', 'shy.shop.test')} == {'shop.test': 'none', 'shy.shop.test': 'silent'}"
    api GET "$at/services.csv?cert=unread" >"$files/services.csv"
    expect "and so in the file" grep -q 'shy.shop.test,443,.*,not read,,,' "$files/services.csv"
}
together lab_scans shop_scans

issue_of() { python3 -c "import json, sys; print(next(i['id'] for i in json.load(open(sys.argv[1]))['issues'] if $1))" "$state"; }
answer() { # expected result, and the status the issue has afterwards
    api POST $at/issues/$issue/verify >/dev/null && finish &&
        holds "$job" "it['status'] == 'done'" &&
        holds "$state" "any(i['id'] == '$issue' and i['last_check']['result'] == '$1' and i['status'] == '$2' for i in it['issues'])"
}

service_is() { # Python expression about the service of tool.shop.test
    api GET $at/services/tool.shop.test/8080 >"$files/service.json" && holds "$files/service.json" "$1"
}
lists_tool() { # query
    api GET "$at/services${1:-}" >"$files/services.json" &&
        holds "$files/services.json" "any(row['host'] == 'tool.shop.test' for row in it['rows'])"
}

lab_goes_on() {
    step "planting a forgotten staging server"
    page staging "Lab staging" "Staging, do not index"
    git_folder staging
    compose up -d --no-deps staging >/dev/null 2>&1
    # Nothing links to vpn.lab.test, so only a person can know about it.
    api POST $at/assets '{"hosts": ["vpn.lab.test"], "mine": "yes", "tags": ["Berlin"]}' >/dev/null
    echo '<a href="http://staging.lab.test:8081/">staging</a>' >>"$work/www/index.html"

    # This time as the operator does it, with make scan.
    once -e TARGET=lab -e PROFILE=standard --entrypoint python admin /app/scripts/scan.py >"$files/scan.txt" 2>&1 ||
        { cat "$files/scan.txt"; exit 1; }
    finish

    step checks
    expect "make scan follows the job" grep -q '^Done: lab.standard' "$files/scan.txt"
    expect "new host is reported" holds "$state" "'staging.lab.test' in {a['host'] for a in it['assets']}"
    expect "exposed .git folder is an issue" holds "$state" \
        "any('staging.lab.test:8081/.git' in i['place'] and i['status'] == 'open' for i in it['issues'])"
    expect "a confirmed asset is scanned although nothing links to it" holds "$state" \
        "any(a['host'] == 'vpn.lab.test' and a['last_seen'] for a in it['assets'])"
    expect "an asset that became a seed keeps its history" holds "$state" \
        "any(s['module'] == 'excavate' for a in it['assets'] if a['host'] == 'dev.lab.test' for s in a['path'])"
    local run shot
    run="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["run"])' "$job")"
    psql "SELECT path FROM evidence_objects WHERE tenant='$TENANT' AND run='$run'" >"$files/files.txt"
    expect "logs, results of our checks and screenshots are kept" sh -c \
        "grep -q '^console.log' '$files/files.txt' && grep -q '^scan.log' '$files/files.txt' && grep -q '^kit.json' '$files/files.txt' && grep -q '^gowitness/screenshots/' '$files/files.txt'"
    compose exec -T "worker$(test "$TENANT" = labcorp || echo 2)" cat "/data/evidence/$(psql "SELECT object_key FROM evidence_objects
        WHERE tenant='$TENANT' AND run='$run' AND path='kit.json'")" >"$files/kit.json"
    expect "ProjectDiscovery's tools ran too" holds "$files/kit.json" \
        "set(it['tools']['versions']) == {'dnsx', 'cdncheck', 'httpx', 'tlsx'} and not set(it['tools']['versions']) & set(it['failed'])"
    expect "httpx names the server of each website" holds "$files/kit.json" \
        "{'lab.test', 'dev.lab.test', 'staging.lab.test'} <= {w['host'] for w in it['tools']['web'] if 'SimpleHTTP' in w['server']}"
    shot="$(grep '^gowitness/screenshots/' "$files/files.txt" | head -1)"
    shot="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$shot")"
    api GET "$at/shots/$run/$shot" >"$files/shot"
    expect "a screenshot can be opened" python3 -c "
import sys
assert open(sys.argv[1], 'rb').read(4).startswith((b'\xff\xd8\xff', b'\x89PNG'))" "$files/shot"

    step "against a list of known hosts"
    # www.lab.test answers, but nothing leads to it. A person named vpn.lab.test, so finding it is no merit.
    for host in lab.test www.lab.test dev.lab.test staging.lab.test vpn.lab.test; do
        echo "{\"host\": \"$host\", \"answer\": \"yes\", \"source\": \"lab.sh\"}"
    done >"$files/known.jsonl"
    coverage() { once --entrypoint python easm /app/scripts/coverage.py --tenant $TENANT --target lab "$@" - <"$files/known.jsonl"; }
    later coverage coverage
    coverage --json >"$files/coverage.json" 2>/dev/null
    settled coverage >"$files/coverage.txt" || { cat "$files/coverage.txt"; exit 1; }
    grep -v '^ *Container ' "$files/coverage.txt" # which Compose says about itself
    expect "found, given and missed hosts are told apart" holds "$files/coverage.json" \
        "[[row['host'] for row in it[part]] for part in ('found', 'given', 'missed', 'not_allowed', 'review')] == [['dev.lab.test', 'staging.lab.test'], ['lab.test', 'vpn.lab.test'], ['www.lab.test'], [], []]"

    step "closing the finding"
    local issue
    issue="$(issue_of "'.git' in i['place'] and i['status'] == 'open'")"
    expect "the open folder is still there" answer still-there open
    rm -r "$work/staging/.git"
    expect "the removed folder is proven fixed" answer gone fixed
    git_folder staging
    scan
    expect "the folder is back" holds "$state" "any('staging.lab.test:8081/.git' in i['place'] and i['status'] == 'open' for i in it['issues'])"
}

shop_goes_on() {
    step "an exposure rule"
    local issue asked kept container began
    issue="$(issue_of "i['module'] == 'rule-admin-tool' and i['status'] == 'open'")"
    expect "the admin tool still breaks the rule" answer still-there open
    page tool "Shop" "Build server"
    expect "without it, the rule is proven kept" answer gone fixed

    step "an asset that is not ours"
    issue="$(issue_of "'old.shop.test:8081/.git' in i['place'] and i['status'] == 'open'")"
    compose stop -t 1 old >/dev/null 2>&1
    expect "a stopped server is no proof of a fix" answer unreachable open
    compose start old >/dev/null 2>&1
    api POST $at/assets '{"hosts": ["old.shop.test"], "mine": "no"}' >/dev/null
    compose stop -t 1 tool >/dev/null 2>&1 # for the next scan, see below
    requests() { docker logs "$(compose ps -q old)" 2>&1 | grep -c ' "[A-Z]* /'; }
    asked="$(requests)"
    expect "the earlier scan asked that server" test "$asked" -gt 0
    scan
    expect "the next scan is done" holds "$job" "it['status'] == 'done'"
    expect "it never asked a server that is not ours" test "$(requests)" = "$asked"
    expect "it says what it left out" holds "$state" "it['scans'][0]['left_out'] == {'count': 1, 'hosts': ['old.shop.test']}"
    expect "the report omits issues on the denied host" holds "$state" \
        "all(i['host'] != 'old.shop.test' for i in it['issues'])"
    expect "the service of a server that was stopped is gone" service_is "it['seen'] == 'gone' and it['changes'][0]['after'] == 'gone'"
    expect "the list leaves it out" refute lists_tool
    expect "until somebody asks" lists_tool "?gone=yes"
    api POST $at/assets '{"hosts": ["old.shop.test"], "mine": ""}' >/dev/null
    api GET $at/state >"$state"
    expect "undo restores the issue without marking it fixed" holds "$state" \
        "any(i['id'] == '$issue' and i['status'] == 'unseen' for i in it['issues'])"

    step "a server that comes back"
    compose start tool >/dev/null 2>&1
    scan
    expect "its service is here again, and its history says so" service_is \
        "it['seen'] == 'here' and [c['after'] for c in it['changes'] if c['what'] == 'service'] == ['here', 'gone']"

    step "the emergency stop"
    scans() { psql "SELECT count(*) FROM scan_runs WHERE tenant='$TENANT' AND purpose='scan'"; }
    kept="$(scans)"
    api POST $at/scan '{"profile": "standard"}' >/dev/null
    eventually 120 scanner_of_job || true
    container="$(scanner_of_job)" container="${container% *}"
    # In brackets, or the shell that asks would find itself.
    eventually 120 docker exec "$container" pgrep -f 'easm.scan.bounde[d]' || true
    expect "BBOT runs without any capability" docker exec "$container" sh -c \
        'grep -q "^CapBnd:.0*$" "/proc/$(pgrep -f "easm.scan.bounde[d]" | head -1)/status"'
    expect "and without the group that opens the spool" docker exec "$container" sh -c \
        'status="/proc/$(pgrep -f "easm.scan.bounde[d]" | head -1)/status"; grep -q "^Gid:.0.0.0.0$" "$status" && ! grep "^Groups:.*[0-9]" "$status"'
    cat >"$files/peek.py" <<'END'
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
    expect "a tool can't see or answer other jobs" docker exec -i "$container" sh -c \
        'exec setpriv --regid=0 --clear-groups --bounding-set=-all python -' <"$files/peek.py"
    # In the middle of the scan, with a browser running, there is the most to end.
    expect "BBOT takes screenshots" eventually 60 docker exec "$container" pgrep -f 'gowitness sca[n]'
    began=$SECONDS
    api POST /api/tenants/$TENANT/stop '{"target": "lab"}' >/dev/null
    finish
    expect "a stop ends the scan (after $((SECONDS - began)) s)" test $((SECONDS - began)) -lt 30
    expect "and says who did it" holds "$job" "it['status'] == 'stopped' and 'owner@shop.test' in it['error']"
    expect "no BBOT is left" nothing_left "$container"
    expect "the stopped scan left nothing" test "$(scans)" = "$kept"
}
nothing_left() { # container. No answer is no proof: it may be starting again
    local found
    for _ in $(seq 100); do
        found="$(docker exec "$1" sh -c 'pgrep -af "easm.scan.bounde[d]|gowitnes[s]|chrom[e]"; echo "exit $?"' 2>/dev/null)" || true
        case "$found" in "exit 1") return ;; *"exit 0") echo "$found"; return 1 ;; esac
        sleep 0.2
    done
    echo "the scanner never answered"
    return 1
}
together lab_goes_on shop_goes_on

step "a scan with a broken module"
# BBOT's module for websites, which gives up at the first address. Both scanners get it, as either may take the job.
# Not as http.py: client.py lies in the same folder and would take it for Python's own.
http="$(docker run --rm --network none --entrypoint python $project:scanner -c \
    'import importlib.util as u; print(u.find_spec("bbot").submodule_search_locations[0] + "/modules/http.py")')"
docker run --rm --network none --entrypoint cat $project:scanner "$http" >"$work/broken_module.py"
cat >>"$work/broken_module.py" <<'END'


async def _give_up(self, *events):
    self.set_error_state("broken by the lab")


http.handle_batch = _give_up
END
cat >"$work/broken.yaml" <<END
services:
  scanner: { volumes: ["$work/broken_module.py:$http:ro"] }
  scanner2: { volumes: ["$work/broken_module.py:$http:ro"] }
END
compose -f "$work/broken.yaml" up -d --no-deps scanner scanner2 >"$work/up.txt" 2>&1 || { cat "$work/up.txt"; exit 1; }
customer shopcorp
api POST /api/tenants/$TENANT/resume '{"target": "lab"}' >/dev/null # after the emergency stop
expect "the server is running" test "$(docker inspect "$(compose ps -q tool)" --format '{{.State.Running}}')" = true
scan
expect "the scan ends all the same" holds "$job" "it['status'] == 'done'"
expect "what it could not see is not gone" service_is "it['seen'] == 'unseen' and it['seen_why'] == 'http failed'"
expect "and is in the list" lists_tool

step "the page"
customer labcorp
api GET $at/export/report.html >"$files/report.html"
expect "the report is written" grep -q '</html>' "$files/report.html"
expect "the page opens" sh -c "curl -fsS --noproxy '*' $LAB_URL/ | grep -qi '<html'"
expect "nobody else gets in" test "$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' $LAB_URL$at/state)" = 401
echo "Lab passed after $SECONDS s."
