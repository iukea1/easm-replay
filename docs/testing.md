# Testing

```bash
make test                                     # full suite with parallel workers
make test T=tests/test_web.py                 # one file in one process with uv
make test T=tests/test_web.py ARGS="-k viewer -x"
make test-again                               # only what failed the last time
make lint                                     # names that don't exist and the like, in a second
make hooks                                    # once: lint and all tests before each push from this clone
```

Run `make lint test` before pushing. Install [uv](https://docs.astral.sh/uv/) for lint, local tests and `make test-again`. Without uv, `make test` falls back to `make test-docker`. You don't need to run `make up` before testing. Local pytest starts the shared server if needed. If neither Docker nor the server is available, pytest skips database tests locally and reports this in the header. CI fails in that case.

| Command | What it checks | Needs |
|---|---|---|
| `make test` | everything but BBOT, on your code as it is | uv, Docker |
| `make test-docker` | the same inside the image that we ship, on its locked versions | Docker |
| `make test-scanner` | gate, scanner and checks inside the BBOT image | 3 GB for that image |
| `make lab` | real scans of a throwaway lab, from the invitation to the report | the same |

## Databases

One PostgreSQL container, `easm-test-db-1`, serves all worktrees of a computer. It lives in memory and never waits for a disk. It is not the server of `compose.yaml`, so no test ever gets near real data.

On startup Docker checks TCP readiness every 200 ms for up to 30 seconds. Once healthy, the shared server gets one check every 20 seconds and three consecutive failures mark it unhealthy. Existing servers keep their current settings until the next planned recreation. Stopping one discards every worktree database in it.

```text
easm-test-db-1
├── easm_tpl_schema_<hash>      all migrations applied             0.15 s to make, once for each set of migrations
├── easm_tpl_seed_<hash>        and five customers in it           seconds to make, once for each state of src/easm and day
├── easm_run_<worktree>_<id>    a copy for one test process        about 0.02 s
├── easm_run_<worktree>_<id>    a copy for one test class
└── easm_dev_<worktree>_<hash>  what `make up` made in a worktree, see below
```

- **Seed.** Most tests start with the schema and make the few rows they need. Tests of whole customers set `SEEDED = True` in their class (see `WebCase`) and get a copy with the customers of [`tests/seed.py`](../tests/seed.py), evidence files included. They may change everything, because nobody else sees the copy. [`tests/SEED.md`](../tests/SEED.md) says which case each row is there for, and `tests/test_seed_coverage.py` fails when a shape of data has no row.
- **Worktrees.** Each run has databases of its own, named after its worktree. The hashes keep apart what differs: a branch with a new migration gets its own template, and two worktrees with the same migrations share one.
- **Cleaning up.** A run drops its copies when it ends. It also holds a lock on each, which the server frees when the process is gone, however it ended. The next run, of any worktree, drops the copies whose lock is free. So nothing is left of a run that was killed or of a worktree that was deleted. The server keeps the six most recently used templates of each kind.
- **Limits.** Roles and their passwords belong to the server, not to a database. A migration that changes the rights of `easm_app` as a role (`ALTER ROLE`) reaches the other worktrees too. Grants on tables don't.
- **Turns.** Local `make test` with uv uses half the cores by default, rounded down, with at least four workers when available. On machines with eight or more cores the default limit is two concurrent runs (`EASM_TEST_RUNS`). If pytest says it is waiting for a turn, let it wait. A single-process run such as `make test T=tests/test_web.py` with uv skips the queue.
- **Memory.** The server's files live in memory, at most 3 GB of them, and the container gets at most 5 GB (`EASM_TEST_DB_MEMORY`) and the same CPU budget as a full local test run by default.

`make test-stop` removes the container, for example to give it new limits. It refuses while worktrees have databases there. `EASM_TEST_DB_PORT` moves it from port 25432. With `EASM_TEST_DATABASE_URL` the tests use another server, where the user has to be allowed to create databases and roles; set it to nothing to go without. The tests refuse a server on another computer, before they connect, and one that keeps its data (`fsync` is on).

`python -m unittest discover -s tests` still works, for example inside the BBOT image, which has no pytest. It needs `EASM_TEST_DATABASE_URL` for the tests with a database.

## Reproducing a bug with the seed

Look up the record in [the seed guide](../tests/SEED.md) first. For example, `seed-shapes` has a target called `expired` whose permission has ended. If the case is missing, add a fictional example in [seed.py](../tests/seed.py), describe it in the guide and add a regression test. Run `make test T=tests/test_seed_coverage.py` to check the seed, then run the regression test. Keep real customer records out of the seed.

## A development database for each worktree

In a linked git worktree, `make up`, `make web`, `make start` and the rest use a database, containers, volumes, images and a web port of its own. So a new migration on one branch doesn't reach the others, and `make clean` removes only what belongs to the worktree. The main checkout is as it always was: it has the server of `compose.yaml`, which keeps its data.

[`scripts/worktree.py`](../scripts/worktree.py) does it. It writes a `.env` that makes plain `docker compose run --rm admin ...` do the right thing too, and [`compose.worktree.yaml`](../compose.worktree.yaml) sends the containers to the shared server. The generated block in `.env` includes the web port and connection strings for programs running on the host. **Stopping the shared server discards all worktree databases.** The next `make up` removes leftover containers and volumes for this worktree and creates an empty database.

| Command | What it does |
|---|---|
| `make env` | Write the worktree settings in `.env` without starting anything |
| `make up` | Create the database if missing and apply new migrations |
| `make psql` | Open this worktree’s database as its owner |
| `make db-reset` | Remove this worktree’s containers, volumes and database, keep its images and rebuild the database. Useful after editing an applied migration |
| `make db-status` | List worktrees, database sizes and server usage. Warn about unexpected PostgreSQL containers or databases over 100 MB |
| `make db-gc DRY=1` | Preview eligible resources and reasons. Run `make db-gc` to remove them |
| `make clean` | Remove this worktree’s containers, volumes, images and database |

A linked worktree checks for abandoned resources during `make up`. Local pytest also triggers a background check at most every ten minutes. Cleanup skips the current worktree. It looks for deleted worktrees and, when the GitHub CLI can read pull requests, branches still at the last commit of a merged or closed PR with no open PR. Cleanup only drops databases marked by the script. It skips active databases and normally waits for five minutes of inactivity. A worker still polling after its worktree disappeared doesn't reset that timer. The script logs removals in `easm-worktree.log` in the shared Git directory. The default limit is 12 development databases (`EASM_DEV_DATABASES`).

In T3 Code, [t3.json](../t3.json) prepares `.env`, installs the pre-push hook and syncs the test dependencies when it creates a worktree. Settling the thread removes that worktree’s development resources.

## Coding agents

Codex reads [`AGENTS.md`](../AGENTS.md) and Claude Code imports it through [`CLAUDE.md`](../CLAUDE.md). Both use the same project skills. Claude Code also calls [`scripts/guard.py`](../scripts/guard.py) before Bash commands to catch attempts to start another PostgreSQL server or copy a database. That hook is separate from skills.

Both tools can pick a skill for the task. You can also ask either tool to `Use easm-tests to add a regression test` or `Use easm-pull-request to draft the description`. Each tool has its own shortcut.

| Task | [Codex CLI](https://learn.chatgpt.com/docs/build-skills) | [Claude Code](https://code.claude.com/docs/en/skills) |
|---|---|---|
| [Write or change tests](../.agents/skills/easm-tests/SKILL.md) | `$easm-tests` | `/easm-tests` |
| [Write, open or update a PR](../.agents/skills/easm-pull-request/SKILL.md) | `$easm-pull-request` | `/easm-pull-request` |

Edit skills only in [`.agents/skills`](../.agents/skills). The entire `.claude/skills` directory links there, so additions, renames and removals reach both tools without a sync step. Keep one folder per skill, with a `SKILL.md` following the [Agent Skills format](https://agentskills.io/specification). Match the `name` to the folder, keep the `easm-` prefix to avoid personal skill names, and describe when to use it.

Keep routine rules and short task cues in `AGENTS.md`. Each project skill takes priority over general skills for the same task, including routine verification. Both clients load the workflow in `SKILL.md` on demand. Keep required steps there and link optional material in `references/` with a sentence saying when to read it. Avoid importing skill files at startup. When the tasks change, update the cues and this table.

Run `make test T=tests/test_skills.py` to check the shared instructions, directory link, skill names, metadata and local file links. To check discovery, start a fresh session in the checkout and look for the names in `/skills` in each CLI. If Git checked out the link as plain text, enable symlinks for the checkout. Both agents can still read the skill directly from `.agents/skills`.

## The lab

`make lab` starts the whole platform with two customers, who scan servers of their own in a network without a way out. It takes about a minute and a half, once the BBOT image is there.

Every worktree has a lab of its own, `easm-lab-<hash of its folder>`, on a free port, so several can run at the same time. It is removed at the end, also after a failure or Ctrl-C. If the computer went down in between, the next run in that folder removes it. Labs whose worktree was deleted go with the next run in any other. `LAB_KEEP=1 make lab` leaves everything running and says where. The lab needs Docker Compose 2.24 or newer.

If several machines or dev containers share one Docker server, don't run the lab in two of them at once: the folder of one doesn't exist for the other, which then takes that lab for abandoned.

## CI

Every pull request runs these at the same time. A new push ends the run of the one before, and a pull request that only changes `docs/` skips all but the first and the last.

| Job | What it does |
|---|---|
| `changes` | looks whether there is more than documents, and after a merge whether the pull request has tested exactly this |
| `test` | lint and `make test` on the newest Python. On every version we support when packages or the workflows change, and every night |
| `docker` | builds our image, tests inside it, the guided demo, the web service |
| `collector`, `scanner`, `lab` | the BBOT images |
| `ci` | passes when all of them did. The one to require in the settings of the branch |

Main isn't tested again when a merge holds exactly the files that its pull request has tested, on the same state of main and less than a day ago. [`scripts/ci_reuse.py`](../scripts/ci_reuse.py) asks GitHub for the proof, and any doubt means that everything runs: a direct push, a fork, a main that moved on, a change to the workflow or to that script. "Re-run all jobs" always tests. The run at night never takes the result of a pull request. It is skipped while main hasn't changed since the last one, for a week at most.

All of it is free. GitHub charges nothing for its [standard runners in a public repository](https://docs.github.com/en/billing/concepts/product-billing/github-actions), and runs up to 20 jobs at once on the Free plan. Larger runners always cost, so `tests/test_workflows.py` refuses them. If this repository ever becomes private, the minutes start to count.

## Versions

`pyproject.toml` says which versions can work, and `uv.lock` which ones we test and ship. Dependabot opens one pull request a week for each group. A release has to be seven days old. To raise them yourself: `uv lock --upgrade`, then `make test`.

BBOT, the Python version of our image and the major version of PostgreSQL are left out on purpose. What a scan profile may do was checked against one BBOT version. And a newer PostgreSQL can't read the volume of an older one: that needs a dump and a restore.
