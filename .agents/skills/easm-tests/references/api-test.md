# Listing targets for a seeded tenant

In `Reading(ApiCase)` in `tests/test_api.py`, `self.get` uses the demo owner. Sign in separately to read `seed.SHAPES`, which has both targets. Checking that `bare` appears makes this test catch an accidentally empty list.

```python
def test_an_archived_target_is_not_offered(self):
    owner = self.person(seed.SHAPES, "owner")
    listed = self.ok(owner.get(f"/api/tenants/{seed.SHAPES}/targets"))["targets"]
    names = {t["name"] for t in listed}
    self.assertIn("bare", names)
    self.assertNotIn("archived", names)
```

Mocking the private `state._targets` query and asserting it was called would miss incorrect results and break on a rename.
