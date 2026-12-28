#!/usr/bin/env python3
"""A development database, containers and a port for each linked git worktree. `make up` and its friends call this.

    env      write what `docker compose` needs into the worktree's .env. Costs nothing, starts nothing
    up       start the shared server, make this worktree's database if it is missing, apply its new migrations
    reset    the same with a fresh database
    drop     remove this worktree's containers, volumes, images and database
    gc       the same for worktrees that are gone and for branches whose pull request is merged or closed. --dry-run
    status   what there is, and what looks wrong

The databases live on the server of the tests (compose.test.yaml), which is in memory: nothing in them is for keeping.
The main checkout is left alone. It has the server of compose.yaml, which keeps its data.

This removes things by itself, so it only touches databases called easm_dev_* that carry its note, and Docker projects
called easm-dev-<hash> that carry its label. Needs git and Docker, and no Python package.
"""
import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER, CONTAINER = "easm-test", "easm-test-db-1"
PREFIX, PROJECT = "easm_dev_", re.compile(r"easm-dev-[0-9a-f]{8}")
BEGIN, END = "# --- written by scripts/worktree.py ---", "# --- end ---"
LIMIT = int(os.getenv("EASM_DEV_DATABASES") or 12)
BUSY = 300  # seconds since the last use in which nothing is removed
ASK = 300  # seconds between two looks at the pull requests
AUTO = 600  # seconds between two rounds of `gc --auto`
BUDGET = 100  # MB: a larger database has more than made-up data in it, or a copy of something


class Failed(Exception):
    pass


def out(*command, check=True, **more):
    done = subprocess.run(command, capture_output=True, text=True, **more)
    if check and done.returncode:
        raise Failed(f"{' '.join(command[:4])}...: {(done.stderr or done.stdout).strip()[-800:]}")
    return done.stdout.strip() if not done.returncode else ""


def git(*command, **more):
    return out("git", "-C", str(ROOT), *command, **more)


def common():
    """The .git folder that all worktrees of this clone share."""
    return Path(git("rev-parse", "--path-format=absolute", "--git-common-dir"))


def linked():
    if not (ROOT / ".git").is_file():
        return False  # a folder in the main checkout, and nothing in a copy without git
    return Path(git("rev-parse", "--path-format=absolute", "--git-dir")) != common()


# Names


def names(root=ROOT):
    """What belongs to a worktree is named after its folder, so it is the same each time."""
    key = hashlib.sha256(os.fsencode(root)).hexdigest()[:8]
    word = re.sub("[^a-z0-9]+", "_", root.name.lower()).strip("_")[:30]
    return {"project": f"easm-dev-{key}", "database": f"{PREFIX}{word}_{key}"}


def free_port(key):
    """The same one for the same worktree if it can be, below 32768, where Linux takes ports for its own use."""
    first = int(key, 16) % 4000
    for step in range(4000):
        port = 26000 + (first + step) % 4000
        with socket.socket() as probe, contextlib.suppress(OSError):
            probe.bind(("127.0.0.1", port))
            return port
    raise Failed("no free port between 26000 and 30000")


def settings(name, port, root=ROOT, server_port=None):
    def dsn(user, password):
        return f"postgresql://{user}:{password}@127.0.0.1:{server_port or 25432}/{name['database']}"

    return {
        "COMPOSE_PROJECT_NAME": name["project"], "COMPOSE_FILE": "compose.yaml:compose.worktree.yaml",
        "COMPOSE_PATH_SEPARATOR": ":", "EASM_WORKTREE": str(root), "EASM_WORKTREE_DB": name["database"],
        "EASM_WEB_PORT": port,
        # For programs outside of Docker: set -a; . ./.env; set +a
        "EASM_ADMIN_DATABASE_URL": dsn("easm", "local-dev-only"), "DATABASE_URL": dsn("easm_app", "app-local-dev-only"),
        "EASM_AUTH_DATABASE_URL": dsn("easm_auth", "auth-local-dev-only"),
        "EASM_WORKER_DATABASE_URL": dsn("easm_worker", "worker-local-dev-only"),
    }


def with_settings(text, values):
    """The text of a .env with our part in it. The rest belongs to the person and stays; ours comes last and wins."""
    text = re.sub(rf"\n*{re.escape(BEGIN)}.*?{re.escape(END)}\n?", "\n", text, flags=re.S).strip("\n")
    ours = "\n".join([BEGIN, *(f"{key}='{value}'" for key, value in values.items()), END, ""])
    return f"{text}\n\n{ours}" if text else ours


def write_env():
    if "'" in str(ROOT):
        raise Failed("the path of a worktree must not contain a quote")
    path, name = ROOT / ".env", names()
    text = path.read_text() if path.exists() else ""
    before = re.search(rf"COMPOSE_PROJECT_NAME='{name['project']}'.*?EASM_WEB_PORT='(\d+)'", text, re.S)
    port = int(before[1]) if before else free_port(name["project"][-8:])
    new = with_settings(text, settings(name, port, server_port=os.getenv("EASM_TEST_DB_PORT")))
    if new != text:
        path.write_text(new)
        path.chmod(0o600)
    return name


# The shared server


def psql(query, database="easm"):
    done = subprocess.run(["docker", "exec", "-i", CONTAINER, "psql", "-U", "easm", "-d", database, "-qAtX", "-v",
                           "ON_ERROR_STOP=1"], input=query, capture_output=True, text=True)
    if done.returncode:
        raise Failed(f"the shared database server: {done.stderr.strip()[-500:]}")
    return done.stdout.strip()


def quoted(text):
    return "'" + text.replace("'", "''") + "'"


def running():
    return bool(shutil.which("docker")) and CONTAINER in out(
        "docker", "ps", "--filter", f"name=^{CONTAINER}$", "--format", "{{.Names}}", check=False)


def cores():
    """Half of them for the server, or all of a few. As in tests/server.py."""
    have = os.cpu_count() or 1
    return max(have // 2, min(have, 4))


def start_server():
    if running():
        return
    out("docker", "compose", "-p", SERVER, "-f", str(ROOT / "compose.test.yaml"), "up", "-d", "--wait", "--no-recreate",
        "db", env={"EASM_TEST_DB_CPUS": str(cores()), **os.environ})


def databases():
    """{name: {what its note says, size, seconds since the last use, whether something runs in it}}"""
    if not running():
        return {}
    rows = psql(f"""
        SELECT json_build_object('name', d.datname, 'note', shobj_description(d.oid, 'pg_database'),
          'size', pg_database_size(d.oid),
          'active', EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datid = d.oid AND a.state <> 'idle'),
          'idle', (SELECT extract(epoch FROM now() - max(a.state_change)) FROM pg_stat_activity a WHERE a.datid = d.oid))
        FROM pg_database d WHERE starts_with(d.datname, '{PREFIX}') ORDER BY d.datname""")
    found = {}
    for row in map(json.loads, rows.splitlines()):
        with contextlib.suppress(ValueError, TypeError, KeyError):  # without our note it isn't ours
            note = json.loads(row["note"])
            if PROJECT.fullmatch(note["project"]):
                quiet = time.time() - note["used"]
                found[row["name"]] = {**row, **note, "since_up": quiet,
                                      "quiet": quiet if row["idle"] is None else min(quiet, row["idle"])}
    return found


def remember(name, created=None):
    note = {"project": name["project"], "worktree": str(ROOT), "clone": str(common()),
            "branch": git("rev-parse", "--abbrev-ref", "HEAD"), "created": created or int(time.time()),
            "used": int(time.time())}
    psql(f"COMMENT ON DATABASE {name['database']} IS {quoted(json.dumps(note))}")


@contextlib.contextmanager
def roles_to_ourselves():
    """Migrations change roles, which belong to the whole server. The tests queue up with the same lock, see support.py."""
    holder = subprocess.Popen(["docker", "exec", "-i", CONTAINER, "psql", "-U", "easm", "-d", "easm", "-qAtX"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        holder.stdin.write("SELECT pg_advisory_lock(x'6561736D'::int)::text || 'mine';\n")
        holder.stdin.flush()
        if "mine" not in holder.stdout.readline():
            raise Failed("the shared database server does not answer")
        yield
    finally:
        holder.stdin.close()
        holder.wait()


# Commands


def up(fresh=False):
    if not linked():
        raise Failed("this is the main checkout, which keeps its own server: use make up")
    name = write_env()
    start_server()
    if fresh:
        drop(images=False)
    with contextlib.suppress(Failed):  # nobody should wait for the cleaning of others to work
        gc()
    there = databases()
    if name["database"] not in there:
        if len(there) >= LIMIT:
            raise Failed(f"there are {len(there)} development databases, and {LIMIT} is the most. See make db-status, "
                         "remove one with `make clean` in its worktree, or raise EASM_DEV_DATABASES")
        remove_project(name["project"], images=False)  # evidence of a database that the server has forgotten
        psql(f"CREATE DATABASE {name['database']}")
    remember(name, there.get(name["database"], {}).get("created"))
    with roles_to_ourselves():
        # --build: a migration that was just written has to be in the image
        done = subprocess.run(["docker", "compose", "run", "--rm", "--build", "migrate"], cwd=ROOT, env=clean())
    if done.returncode:
        raise Failed("the migrations did not work. If one was changed after it was applied: make db-reset")
    print(f"database {name['database']} is ready, for this worktree alone")


def clean():
    """The environment without what would win over .env."""
    ours = {"COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "EASM_WORKTREE", "EASM_WORKTREE_DB", "EASM_WEB_PORT"}
    return {key: value for key, value in os.environ.items() if key not in ours}


def remove_project(project, images=True):
    if not PROJECT.fullmatch(project):
        raise Failed(f"{project} is not one of ours")
    mine = f"label=com.docker.compose.project={project}"
    for _ in range(3):  # what is just being removed by itself can't be removed by us, but still holds the network
        ids = out("docker", "ps", "-aq", "--filter", mine).split()
        if not ids:
            break
        out("docker", "rm", "-f", "-v", *ids, check=False)
    for kind in ("network", "volume"):
        if ids := out("docker", kind, "ls", "-q", "--filter", mine).split():
            out("docker", kind, "rm", *ids, check=False)
    if images and (ids := out("docker", "image", "ls", "--filter", f"reference={project}:*", "--format",
                              "{{.Repository}}:{{.Tag}}").split()):
        out("docker", "image", "rm", *ids, check=False)


def remove(project, database, why, images=True):
    remove_project(project, images)
    if database:
        if not re.fullmatch(PREFIX + "[a-z0-9_]+", database):
            raise Failed(f"{database} is not one of ours")
        psql(f"DROP DATABASE IF EXISTS {database} WITH (FORCE)")
    line = f"{dt.datetime.now().isoformat(timespec='seconds')} removed {database or project}: {why}"
    with (common() / "easm-worktree.log").open("a") as log:
        log.write(line + "\n")
    print(line.partition(" ")[2])


def drop(images=True):
    if not linked():
        raise Failed("this is the main checkout, whose data is for keeping")
    if not shutil.which("docker") or not out("docker", "info", "--format", "{{.ID}}", check=False):
        return
    name = names()
    there = name["database"] in databases()
    if there or name["project"] in projects():
        remove(name["project"], name["database"] if there else None, "asked for in its worktree", images)


def projects():
    """{Docker project: folder of its worktree}, of those with our label."""
    form, found = '{{.Label "com.docker.compose.project"}}\t{{.Label "easm.worktree"}}', {}
    for kind in (("ps", "-a"), ("volume", "ls")):
        for line in out("docker", *kind, "--filter", "label=easm.worktree", "--format", form).splitlines():
            project, _, folder = line.partition("\t")
            if PROJECT.fullmatch(project) and os.path.isabs(folder):
                found[project] = folder
    images = out("docker", "image", "ls", "--filter", "label=easm.worktree", "--format", "{{.Repository}}:{{.Tag}}").split()
    for image in images:
        project = image.partition(":")[0]
        if PROJECT.fullmatch(project) and project not in found:
            folder = out("docker", "image", "inspect", image, "--format", '{{index .Config.Labels "easm.worktree"}}', check=False)
            if os.path.isabs(folder):
                found[project] = folder
    return found


def pull_requests():
    """{branch: [{state, headRefOid, number}]}, kept for a few minutes. None if nobody can tell."""
    kept = common() / "easm-pull-requests.json"
    with contextlib.suppress(OSError, ValueError):
        if time.time() - kept.stat().st_mtime < ASK:
            return json.loads(kept.read_text())
    if not shutil.which("gh"):
        return None
    try:
        text = out("gh", "pr", "list", "--state", "all", "--limit", "200", "--json", "number,state,headRefName,headRefOid",
                   cwd=ROOT, timeout=20)
        found = {}
        for one in json.loads(text):
            found.setdefault(one["headRefName"], []).append(one)
    except (Failed, ValueError, subprocess.TimeoutExpired):
        return None
    new = kept.with_suffix(f".{os.getpid()}")
    new.write_text(json.dumps(found))
    new.replace(kept)
    return found


def is_gone(folder):
    """A folder that we may not see is not gone."""
    try:
        os.stat(folder)
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def finished(branch, head, requests):
    """Why the work of this branch is over, or None. New commits after the merge mean that it goes on."""
    mine = (requests or {}).get(branch) or []
    if not mine or any(one["state"] == "OPEN" for one in mine):
        return None
    last = max(mine, key=lambda one: one["number"])
    return f"pull request #{last['number']} is {last['state'].lower()}" if last["headRefOid"] == head else None


def leftovers():
    """[(project, database or None, why, why not now or None)]"""
    here, this, found = str(common()), names()["project"], []
    listed = {line[9:] for line in git("worktree", "list", "--porcelain").splitlines() if line.startswith("worktree ")}
    there, requests = databases(), None
    for name, about in there.items():
        folder = about["worktree"]
        if about["project"] == this:
            continue
        why, quiet = None, about["quiet"]
        if is_gone(folder) or (about["clone"] == here and folder not in listed):
            # Its worker may still be running, and asks for jobs all the time. That is nobody's use
            why, quiet = "its worktree is gone", about["since_up"]
        elif about["clone"] == here:
            requests = requests if requests is not None else pull_requests() or {}
            branch = out("git", "-C", folder, "rev-parse", "--abbrev-ref", "HEAD", check=False)
            why = finished(branch, out("git", "-C", folder, "rev-parse", "HEAD", check=False), requests)
        if why:
            wait = "something runs in it" if about["active"] else "it was just used" if quiet < BUSY else None
            found.append((about["project"], name, why, wait))
    with_database = {about["project"] for about in there.values()}
    for project, folder in projects().items():
        if project != this and project not in with_database and is_gone(folder):
            found.append((project, None, "its worktree is gone", None))
    return found


@contextlib.contextmanager
def alone():
    """One cleaning at a time. Gives False if another one is at it."""
    import fcntl

    with (common() / "easm-worktree.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


def gc(dry=False, auto=False):
    if not shutil.which("docker") or not out("docker", "info", "--format", "{{.ID}}", check=False):
        return
    with alone() as mine:
        stamp = common() / "easm-worktree.gc"
        if not mine or auto and stamp.exists() and time.time() - stamp.stat().st_mtime < AUTO:
            return
        found = leftovers()
        for project, database, why, wait in found:
            if dry or wait:
                print(f"{'would keep for now' if wait else 'would remove'} {database or project}: {why}"
                      f"{', but ' + wait if wait else ''}")
            else:
                remove(project, database, why)
        if dry and not found:
            print("nothing to remove")
        if not dry:
            stamp.touch()


def status():
    there = databases()
    print(f"server {CONTAINER}: {'running' if running() else 'not running, the next make test or make up starts it'}")
    if running():
        size, used = out("docker", "exec", CONTAINER, "df", "-Pm", "/var/lib/postgresql/data").splitlines()[1].split()[1:3]
        rest = psql("SELECT count(*) FILTER (WHERE starts_with(datname, 'easm_run_')) || ' databases of running tests, ' || "
                    "count(*) FILTER (WHERE starts_with(datname, 'easm_tpl_')) || ' templates' FROM pg_database")
        connections = psql("SELECT count(*) || ' of ' || current_setting('max_connections') FROM pg_stat_activity")
        print(f"  {used} of {size} MB used, {connections} connections, {rest}")
    for name, about in there.items():
        age = "in use" if about["active"] else f"used {about['quiet'] / 60:.0f} min ago"
        print(f"  {name}  {about['size'] / 1e6:.0f} MB  {about['branch']}  {age}  {about['worktree']}")
    if not there:
        print("  no development database")
    if running():
        for line in psql("SELECT datname || ' has ' || pg_database_size(oid) / 1000000 || ' MB' FROM pg_database "
                         f"WHERE pg_database_size(oid) > {BUDGET}000000").splitlines():
            print(f"WARNING: {line}. The most is {BUDGET}: is it a copy of real data?")
    form = '{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}'
    servers = [line.split("\t") for line in out("docker", "ps", "--format", form).splitlines()]
    others = [(name, project) for name, image, project in servers
              if name != CONTAINER and re.search(r"(^|/)(postgres|pgvector|postgis|timescaledb)\b", image)]
    for name, project in others:
        if project == "easm-replay":
            print(f"{name} is the server of the main checkout, which keeps its data")
        elif project.startswith("easm-lab-"):
            print(f"{name} belongs to a lab, which removes it at the end")
        else:
            print(f"WARNING: another PostgreSQL is running: {name} ({'project ' + project if project else 'no project'})")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("env", "up", "reset", "drop", "gc", "status"))
    p.add_argument("--dry-run", action="store_true", help="gc: only say what would go, and why")
    p.add_argument("--auto", action="store_true", help="gc: do nothing if the last round was minutes ago")
    a = p.parse_args(argv)
    try:
        if a.command == "env":
            linked() and write_env()
        elif a.command in ("up", "reset"):
            up(fresh=a.command == "reset")
        elif a.command == "gc":
            gc(a.dry_run, a.auto)
        else:
            {"drop": drop, "status": status}[a.command]()
    except Failed as error:
        sys.exit(f"worktree.py: {error}")


if __name__ == "__main__":
    main()
