# Testing

```bash
make test                                     # everything, on all cores
make test T=tests/test_web.py                 # one file, in one process: prints and debuggers work
make test T=tests/test_web.py ARGS="-k viewer -x"
make test-again                               # only what failed the last time
make lint                                     # names that don't exist and the like, in a second
```

You need Docker and [uv](https://docs.astral.sh/uv/). Without uv, `make test` runs inside our image, as `make test-docker` always does. Plain `pytest` works too, and starts the database by itself. Without Docker, the tests that need a database are skipped, and the first line says so.

| Command | What it checks | Needs |
|---|---|---|
| `make test` | everything but BBOT, on your code as it is | uv, Docker |
| `make test-docker` | the same inside the image that we ship, on its locked versions | Docker |
| `make test-scanner` | gate, scanner and checks inside the BBOT image | 3 GB for that image |
| `make lab` | real scans of a throwaway lab, from the invitation to the report | the same |

## Databases

One PostgreSQL container, `easm-test-db-1`, serves all worktrees of a computer. It lives in memory and never waits for a disk. It is not the server of `compose.yaml`, so no test ever gets near real data.

```text
easm-test-db-1
├── easm_tpl_schema_<hash>      all migrations applied             0.15 s to make, once for each set of migrations
├── easm_tpl_seed_<hash>        and three customers in it          seconds to make, once for each state of src/easm and day
├── easm_run_<worktree>_<id>    a copy for one test process        about 0.02 s
└── easm_run_<worktree>_<id>    a copy for one test class
```

- **Seed.** Most tests start with the schema and make the few rows they need. Tests of whole customers set `SEEDED = True` in their class (see `WebCase`) and get a copy with the customers of [`tests/seed.py`](../tests/seed.py), evidence files included. They may change everything, because nobody else sees the copy.
- **Worktrees.** Each run has databases of its own, named after its worktree. The hashes keep apart what differs: a branch with a new migration gets its own template, and two worktrees with the same migrations share one.
- **Cleaning up.** A run drops its copies when it ends. It also holds a lock on each, which the server frees when the process is gone, however it ended. The next run, of any worktree, drops the copies whose lock is free. So nothing is left of a run that was killed or of a worktree that was deleted. Of the templates, the six used last are kept.
- **Limits.** Roles and their passwords belong to the server, not to a database. A migration that changes the rights of `easm_app` as a role (`ALTER ROLE`) reaches the other worktrees too. Grants on tables don't.

`make test-stop` removes the container. That is never necessary. `EASM_TEST_DB_PORT` moves it from port 25432. With `EASM_TEST_DATABASE_URL` the tests use another server, where the user has to be allowed to create databases and roles; set it to nothing to go without.

`python -m unittest discover -s tests` still works, for example inside the BBOT image, which has no pytest. It needs `EASM_TEST_DATABASE_URL` for the tests with a database.

## The lab

`make lab` starts the whole platform with two customers, who scan servers of their own in a network without a way out. It takes about a minute and a half, once the BBOT image is there.

Every worktree has a lab of its own, `easm-lab-<hash of its folder>`, on a free port, so several can run at the same time. It is removed at the end, also after a failure or Ctrl-C. If the computer went down in between, the next run in that folder removes it. Labs whose worktree was deleted go with the next run in any other. `LAB_KEEP=1 make lab` leaves everything running and says where. The lab needs Docker Compose 2.24 or newer.

If several machines or dev containers share one Docker server, don't run the lab in two of them at once: the folder of one doesn't exist for the other, which then takes that lab for abandoned.

## CI

Every pull request runs these at the same time. A new push ends the run of the one before, and a pull request that only changes `docs/` skips all but the first and the last.

| Job | What it does |
|---|---|
| `changes` | looks whether there is more than documents |
| `test` | lint and `make test` on every Python version we support |
| `docker` | builds our image, tests inside it, the guided demo, the web service |
| `collector`, `scanner`, `lab` | the BBOT images |
| `ci` | passes when all of them did. The one to require in the settings of the branch |

All of it is free. GitHub charges nothing for its [standard runners in a public repository](https://docs.github.com/en/billing/concepts/product-billing/github-actions), and runs up to 20 jobs at once on the Free plan. Larger runners always cost, so `tests/test_workflows.py` refuses them. If this repository ever becomes private, the minutes start to count.

## Versions

`pyproject.toml` says which versions can work, and `uv.lock` which ones we test and ship. Dependabot opens one pull request a week for each group. A release has to be seven days old. To raise them yourself: `uv lock --upgrade`, then `make test`.

BBOT, the Python version of our image and the major version of PostgreSQL are left out on purpose. What a scan profile may do was checked against one BBOT version. And a newer PostgreSQL can't read the volume of an older one: that needs a dump and a restore.
