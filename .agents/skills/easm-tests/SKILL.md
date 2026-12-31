---
name: easm-tests
description: Write or change tests in this repository, test-first where that fits - which test case to build on, the seed, and what makes a test worth keeping. Use when adding a feature or fixing a bug here, or when asked for tests or TDD.
---

# Tests

`AGENTS.md` has the rules for databases, and `docs/testing.md` says how the tests run. This is about what to write.

## The loop

1. Decide where the behaviour can be seen from outside: an API answer, a command's output, what a function that others call returns. Test there. Tell the user which place you chose, and ask only if it changes what they asked for.
2. Write one test and see it fail for the reason you expect: `make test T=tests/test_web.py ARGS="-k name"`.
3. Write the code that makes it pass, then take the next case. One test at a time, because each shows what the next one should be.
4. Run `make lint test` at the end.

For a bug, the first test is the bug. If it passes before the fix, it tests something else.

## Where a test starts

| It is about | Build on |
|---|---|
| rules without a database | `unittest.TestCase` |
| the web service | `WebCase` in `tests/test_web.py`: an empty database, `self.person(tenant, role)` for somebody who is signed in |
| whole customers over the API | `ApiCase` in `tests/test_api.py`: a copy of the seed, `self.get`, `self.post`, `self.refused` |
| a record with an odd shape | the seed. Look in `tests/SEED.md` first; a new shape needs its row, its line there and a test |

Classes that need the database have `@support.needs_postgres`. Each test class has a copy of its own, so change what you like in it. All data is made up, and hosts end in `.example`, `.test` or `example.com`.

## Worth keeping

A test is worth its time if it can fail for a mistake that somebody could make, and stays quiet when only the inside changes.

```python
# Says what a person gets. Survives any change inside.
def test_an_archived_target_is_not_offered(self):
    owner = self.person(seed.SHAPES, "owner")  # the customer that has one
    listed = self.ok(owner.get(f"/api/tenants/{seed.SHAPES}/targets"))["targets"]
    names = {t["name"] for t in listed}
    self.assertIn("bare", names)
    self.assertNotIn("archived", names)

# Fails when a function is renamed, and passes when the page is wrong.
def test_targets_calls_the_query(self):
    with mock.patch.object(state, "_targets") as query:
        self.owner.get(self.base + "/targets")
    query.assert_called_once()
```

- **The expected value comes from somewhere else than the code**: written out by hand, from the specification or from the seed. A test that computes it the way the code does always passes.
- **Replace only what is outside**: DNS, Slack, Jira, the clock. PostgreSQL is real here. Give a stand-in the answers that the real service gives, errors included.
- **Read through the front door.** Ask the API again instead of the table, unless the row itself is the point, as in the tests that keep customers apart.
- **Name it like a sentence** about the behaviour, as the other tests do.

Small fixes to words or looks don't need a permanent test. Show in the pull request how you checked them.

Based in part on the `tdd` skill of [mattpocock/skills](https://github.com/mattpocock/skills), see [LICENSE.txt](LICENSE.txt).
