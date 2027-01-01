---
name: easm-tests
description: Use when adding features, fixing bugs or writing tests in EASM Replay, including TDD and seed changes. Skip test runs alone.
---

# Tests

1. Check existing coverage. Tell the user which observable behaviour you will test, such as an API response, CLI output or return value.
2. Write one test. Substitute its file and name in `make test T=tests/test_api.py ARGS="-k the_shapes_the_page_relies_on"`. Confirm it ran and failed for the expected reason. If a regression test passes immediately, check the setup and whether the bug still exists.
3. When implementing a fix or feature, make the test pass and repeat for the next case. For a tests-only request, leave production code alone.
4. Run `make lint test`. See `docs/testing.md` for runner details and `AGENTS.md` for database rules.

## Where a test starts

| It is about | Build on |
|---|---|
| rules without a database | `unittest.TestCase` |
| the web service | `WebCase` in `tests/test_web.py` shares a database with other unseeded tests in the process. Use `support.new_tenant()` and sign in with `self.person(tenant, role)` |
| whole customers over the API | `ApiCase` in `tests/test_api.py` sets `SEEDED = True`. Its methods share one copy per class. `self.get`, `self.post` and `self.refused` use the demo owner |
| a record with an odd shape | look in `tests/SEED.md` first. A new shape needs a row in `tests/seed.py`, an entry in the guide and a test |

Database classes have or inherit `@support.needs_postgres`. Keep tests independent of execution order. Use made-up data and follow the host rules in `tests/SEED.md`.

For an example of signing in to a different seeded tenant and checking the response, see [the API test](references/api-test.md).

## Assertions

- Name the behaviour like a sentence. Derive expected values independently from the specification or seed.
- Check the result through the public interface. Inspect a row directly when the row itself matters, as in tenant isolation tests.
- Use real PostgreSQL. Replace external dependencies such as DNS, Slack, Jira and the clock with realistic responses, including errors.

Small fixes to words or looks don't need a permanent test. Show in the pull request how you checked them.

Based in part on the `tdd` skill of [mattpocock/skills](https://github.com/mattpocock/skills), see [LICENSE.txt](LICENSE.txt).
