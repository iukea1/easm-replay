---
name: easm-pull-request
description: Use when drafting a PR title or description, opening a pull request or updating one in EASM Replay. Skip code review alone.
---

# Pull requests

This repository is public. Assume that PR text, pictures and commits may stay readable after deletion.

For a title or description alone, return the requested text in chat using the available diff and verification results. Leave the branch and PR untouched.

## What stays out

Check the title, description, diff, commit messages and pictures for private information, even when drafting.

- Describe real scans in numbers only. Omit customers, hosts, addresses, findings and tickets. Use examples from the seed or invented names ending in `.example`, `.test` or `example.com`.
- Leave out passwords, tokens and keys, including expired ones, and the names, addresses and paths of personal computers.

## Title

Use one plain sentence describing the change for users or developers. Omit `feat:` and `fix:` prefixes. The title becomes the merge commit's text. For example, `Say so when a scan found web servers but no website answered`.

## Description

1. Lead with the problem someone encountered and what happens now. Leave file lists to the diff.
2. Mention relevant limits, migrations, settings and rollback steps.
3. Under `## Verification`, give actual results and identify unrun or unconfirmed checks. Report a regression test failing before the fix only if you observed that failure.
4. Close with the model and tool that made the change when known, using the tool's reported identity.

## Only when asked to open or update a PR

1. Reuse the branch's open PR if one exists.
2. Read the whole diff against the PR's base branch (normally `origin/main`). Check scope and privacy before publishing anything.
3. Run `make lint test` before pushing. For scanner changes, run `make test-scanner` too. Leave the end-to-end lab to CI because it starts a separate PostgreSQL server.
4. Include results in the description. Open new PRs ready for review unless asked for a draft.
5. When the user asked for the change itself, merge your own PR once `ci` passes, without asking again. Merge with a merge commit. A PR you didn't open needs a separate request, and so does one the user only asked you to draft.
