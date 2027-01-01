# For coding agents

Several worktrees of this repository are worked on at the same time, on one computer.

## Project skills

- Use `easm-tests` for features, bug fixes, TDD and test changes. Skip it when only running tests.
- Use `easm-pull-request` to draft, open or update a PR. Skip it for review alone.

These workflows cover routine verification. Skip overlapping general skills unless explicitly requested. For a missing or conflicting skill, read `.agents/skills/<name>/SKILL.md` when needed.

## Databases

- `make test` is all you need. It starts the one shared server if it is missing, copies a small made-up seed in milliseconds and cleans up. One file: `make test T=tests/test_web.py`.
- To see the app run: `make up`, `make web` or `make start`. In a worktree they use a database, containers and a port of its own, and `make db-reset` gives a fresh one. Nothing in it is for keeping.
- Never start a PostgreSQL container, and never dump, restore or copy a database. Every copy costs disk and memory, and a few of them slow the whole computer down for everybody.
- If a test run says that it waits for a turn, let it wait. Don't raise the limit.
- `make db-status` shows what there is and warns about what shouldn't be.

## Before a push

Run `make lint test` here, which takes seconds. Don't push to see whether CI passes: that takes minutes and holds up the others.

## Bugs that depend on a strange record

The seed has a row for every shape of data that matters, see [tests/SEED.md](tests/SEED.md). If a bug needs a shape that isn't there, the fix has three more parts: the row in `tests/seed.py`, its line in `tests/SEED.md`, and a test. Made-up data only.

More in [docs/testing.md](docs/testing.md).
