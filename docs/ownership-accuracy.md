# How good are the automatic ownership answers?

The app answers "is this yours?" by itself when it is sure enough. A wrong "verified" is worse than a question: the next scan may start at somebody else's host. This page explains how to measure those answers with evidence you already have, and how to notice when a change to the scoring makes them worse. Nothing here contacts a host or writes to the database.

## Measure one target

```bash
docker compose run --rm -T admin accuracy acme web                              # with the answers given in the app
docker compose run --rm -T admin accuracy acme web --labels - < labels.jsonl    # and with a file of labels
```

The report has three numbers, each with its counts, and then every wrong one with the reasons that the scoring gave:

| Number | Of what | Question |
|---|---|---|
| Right when it says verified (`precision`) | Labeled assets that it verified | Can you trust a "verified"? |
| Verified automatically (`found`) | Labeled assets that are the company's | How much work does it take away? |
| Left for a person (`left`) | All labeled assets | How much is not verified? Includes hosts that are off limits |

A number based on fewer than 30 labels is shown as counts only, with "not enough labels". 30 is a convention. From there on, the 95% range (Wilson score interval) says how far off the rate could be if the labels were a random sample.

### The file of labels

One JSON object in each line, with exactly these three keys:

```json
{"host": "www.example.com", "answer": "yes", "source": "server list, checked by Sam"}
{"host": "help.example.com", "answer": "no", "source": "contract with the help desk vendor"}
```

`answer` is `yes` or `no`. A line with anything else, or one that contradicts an earlier line, stops the command and is named by its number.

Decide first what "yes" means and keep to it. The [test corpus](#the-check-in-ci) says yes if the company runs what answers at the name, and no for a vendor's service under the company's name. In the app, people may well say "Yes, ours" to `help.example.com`, because the name is theirs. Labels that mix both meanings measure nothing.

## What it does to stay honest

- **The scoring never sees the answers.** It judges every asset again without what people answered: "yes" and "no", tags, and suggested domains that somebody rejected. With them it would only repeat the labels.
- **A statement doesn't confirm itself.** A domain that somebody entered for a company is verified because of that entry, so a label for that domain is not measured. Its other hosts are.
- **Two kinds of labels stay apart.** *Asserted* labels come from the file. *Answered* ones come from the app, and their rates are never mixed. If both name a host and disagree, it is listed and not measured.
- **Unknown hosts are counted, not named.** If a label is about a host that the target has no evidence for, the report shows only how many there are. So a file for the wrong customer doesn't put that customer's names into this report.
- **It reads one tenant.** The command runs as the restricted database user, in a transaction that can't write, so PostgreSQL shows it only the rows of that tenant.

## What you can't conclude

- **Answers in the app say little about all assets.** The app offers "Yes, ours" only where the scoring was unsure. On a verified asset people can only say "Not ours", and mostly do so when it is wrong. That makes `precision` and `found` look worse than they are. For a rate that means something, pick assets at random, verified ones too, and label them in a file.
- **The record doesn't say why somebody answered.** It holds the answer and the time. A host that somebody added on their own looks the same as an answer to a question, so all of them count as *answered*. Every label in a file counts as *asserted*; read `source` to judge whether that is true.
- **Answers leave traces in the evidence.** A confirmed asset becomes a starting point of later scans, so it is seen more often and scores higher. The command can't undo that.
- **The permission stays part of the evidence.** Somebody wrote it, too, so a label for a host that it names is not entirely independent.
- **Assets that no scan found are missing.** This measures answers, not discovery.
- **Labels can be wrong or out of date.** Check the label before you change the scoring.
- **It judges as of today,** as the app does. The same evidence scores lower when no scan has seen the asset for 60 days.

## Catch a scoring that got worse

Save a report before the change, and compare after it:

```bash
mkdir -p private
docker compose run --rm -T admin accuracy acme web --json > private/acme-web.json
docker compose run --rm -T admin accuracy acme web --baseline - < private/acme-web.json
```

The command fails (exit code 1) if more assets are verified wrongly than in the baseline, and names the new ones. Fewer wrong ones pass. Only hosts that have the same label in both reports are compared. A scoring that verifies less passes as well, because asking is safe, but the comparison says so. It also says when the evidence or the day differs, because then the scoring may not be the cause.

To use a file of labels and a baseline together, mount the folder. The container's user has to be able to read the files:

```bash
docker compose run --rm -T -v "$PWD/private:/private:ro" admin \
  accuracy acme web --labels /private/labels.jsonl --baseline /private/acme-web.json
```

> [!WARNING]
> Labels and reports name a customer's hosts. Keep them out of the repository and apart for each customer. Git ignores the folder `private/`.

## The check in CI

`tests/ownership_corpus.py` is a made-up company with labeled hosts: its own servers, vendors behind a CNAME, shared hosting, cloud addresses inside and outside its account, dangling names and related domains. The test suite fails if the scoring verifies more of them wrongly than `tests/ownership_baseline.json` says.

**It shows regressions, not real-world accuracy.** We chose the cases, and nobody knows how often each kind happens at a real customer. So don't quote its numbers as the quality of the product.

The current baseline (`ownership-3`) verifies 11 of 43 assets, all correctly, leaving 32 for review. The previous version (`ownership-2`) verified 13, including one mistake, and left 30 for review. The difference comes from two IP addresses whose only ownership evidence was their approved network. One still belonged to the company and one had been reassigned. Both now need independent evidence or a human answer. The 70-point threshold is a decision rule. These cases cannot establish that a score of 70 means a 70% chance of ownership.

The baseline of the scoring as it was when this check was added ("unversioned"):

| | Count |
|---|---|
| Right when it says verified | 16 of 28 |
| Verified automatically, of the company's own | 16 of 23 |
| Left for a person | 15 of 43 |
| Verified, but not the company's | 12 |

Of those 12, six are vendors behind a CNAME and two are vendors behind a plain address. The others are a web host's page after the contract ended, an address that the provider gave to somebody else, a dangling name that no scan reported, and the domain of a company that was sold.

Labels in the corpus say what is true, whatever the scoring says. After adding a case, or to hold on to a better scoring, save the baseline again and review the difference:

```bash
PYTHONPATH=src python tests/ownership_corpus.py > tests/ownership_baseline.json
```

The corpus has no CNAME to a real cloud provider, because its names are reserved ones. So the cloud export's own "dangling" verdict is not covered there.
