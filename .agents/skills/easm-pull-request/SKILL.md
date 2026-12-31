---
name: easm-pull-request
description: Open or update a pull request in this repository - title, description, verification and what must stay out of it. Use when asked to open, file, create or describe a PR here.
---

# Pull requests

This repository is public. A pull request, its pictures and its commits can be read by anybody and stay readable after they are deleted.

## Before you open it

1. Look for a pull request that the branch already has, and update that one.
2. Read the whole diff against `origin/main`. It should hold what was asked for and nothing else.
3. Run `make lint test` and keep the numbers for the description.
4. Look for what must not be published, in the diff, the commit messages, the description and any picture:
   - real customers, their hosts, addresses, findings or tickets. What a real scan showed is told in numbers, without names. Examples come from the seed or end in `.example`, `.test` or `example.com`
   - passwords, tokens and keys, also ones that no longer work
   - names, addresses and paths of somebody's own computers

## Title

One sentence in plain words that says what is different for the person who uses or develops this. No `feat:` or `fix:` in front. The title becomes the merge commit's text.

- Good: `See which certificates end soon, and who issued them, on the Assets page`
- Good: `Say so when a scan found web servers but no website answered`
- Too close to the code: `Add expiry aggregation to services.py and render badge`

## Description

1. **The problem first**, as somebody met it, then what happens now. A reader who stops after this paragraph knows why the change exists. Leave the list of changed files to the diff.
2. **What it doesn't do**, if a reader could think that it does, and what somebody has to know to deploy it: a migration, a setting, how to go back.
3. **`## Verification`**: what you ran and what came out, such as "`make lint test`: 1,418 passed, 50 skipped". For a bug, say that the new test failed before the fix. Add `make test-scanner` or `make lab` if the change reaches the scanner. Say what you did not try.
4. **The last lines** name the model and the tool that made the change, as the tool reports them.

Open it ready for review, not as a draft, unless you were asked for one. Merging is a separate request.
