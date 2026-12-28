#!/usr/bin/env python3
"""Asked by Claude Code before each shell command (.claude/settings.json). Stops those that make another database or a copy.

It reads the command and nothing else, so it is a reminder and no lock: the server, not this, keeps worktrees apart.
Other agents don't ask it. For them there is AGENTS.md, and `make db-status` shows what they did.
"""
import json
import re
import shlex
import sys

INSTEAD = """One database server serves all worktrees, and the tests copy a small made-up seed in milliseconds. Use:
  make test        starts what it needs
  make up          a development database for this worktree (make web, make start: the app on it)
  make db-reset    a fresh one
AGENTS.md says why."""
COPIES = {"pg_dump", "pg_dumpall", "pg_restore", "pg_basebackup", "createdb"}
SERVERS = re.compile(r"(^|/)(postgres|postgresql|pgvector|postgis|timescaledb)(-ha)?([:@]|$)|/pgvector[:@]?")
BEFORE = {"sudo", "time", "env", "command", "exec", "nohup", "then", "do", "else", "if", "while", "!", "{", "("}
STARTS = {"up", "start", "create", "restart"}


def commands(text):
    """The words of each single command. The text of a heredoc is data."""
    text = re.sub(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?\n\s*\2\b", r"\3\n", text, flags=re.S)
    for line in text.replace("\\\n", " ").splitlines():
        words = shlex.shlex(line, posix=True, punctuation_chars="();<>|&")
        words.whitespace_split, words.commenters = True, "#"
        one = []
        try:
            for word in words:
                if set(word) <= set("();<>|&") and not set(word) <= set("<>&") or word in ("&", "&&"):
                    yield one
                    one = []
                else:
                    one.append(word)
        except ValueError:  # quotes that end on another line
            pass
        yield one


def name(word):
    return word.rpartition("/")[2]


def refused(text):
    """Why this shell command shouldn't run, or None."""
    for words in commands(text):
        while words and (words[0] in BEFORE or re.match(r"\w+=", words[0])):
            words = words[1:]
        if not words:
            continue
        if name(words[0]) in COPIES:
            return f"{name(words[0])} makes a copy of a database."
        if name(words[0]) == "docker-compose":
            words = ["docker", "compose", *words[1:]]
        if name(words[0]) not in ("docker", "podman"):
            continue
        rest = [word for word in words[1:] if word != "container"]
        if "exec" in rest and any(name(word) in COPIES for word in rest):
            return "This makes a copy of a database."
        if rest[:1] == ["compose"]:
            if "easm-test" not in rest and STARTS & set(rest):
                return "docker compose would start containers around make, which knows whose they are."
        elif rest[:1] in (["run"], ["create"]) and any(SERVERS.search(word) for word in rest):
            return "This starts another PostgreSQL."
    return None


if __name__ == "__main__":
    try:
        why = refused(json.load(sys.stdin)["tool_input"]["command"])
    except (ValueError, KeyError, TypeError):
        sys.exit(0)
    if why:
        print(f"{why}\n{INSTEAD}", file=sys.stderr)
        sys.exit(2)  # Claude Code doesn't run the command, and shows this to the agent
