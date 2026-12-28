# Your first real scan

A scan shows what it found. It can't show what it missed, so you need a list of what is really there. This page scans one domain that you own, first with `passive`, then with `standard`, and compares each result with your list.

> [!IMPORTANT]
> Only scan a domain that you own or have written permission to test. The host you rent from or the service in front of it may have rules of its own.

Nobody has done this with this repository yet. `standard` was only tested in [a lab without a way out](TEST_RESULTS.md), with a small profile in its place, so expect surprises, and keep the output.

You need:

- a domain, and access to its DNS settings
- an export of its DNS zone, and of your cloud accounts if you have any
- a server with Docker, set up as in [setup.md](setup.md)

## 1. Write down what you own

> [!WARNING]
> This repository is public, and your list says where to attack you. Keep it in `private/`. Git and the Docker build ignore that folder. Never use `git add -f` on it, and don't paste its content into an issue.

```bash
mkdir -p private && chmod 700 private
git check-ignore private/known.jsonl     # has to print the name again
```

The list has one JSON object per line:

```json
{"host": "www.example.com", "answer": "yes", "source": "zone export"}
{"host": "shop.partner.example", "answer": "no", "source": "review"}
```

`yes` means that it is yours, `no` that you know it is not. `host` is one name or one address. The same host may come from several sources, but two different answers are refused.

Build the images first. The commands below use them:

```bash
docker compose --profile worker build web scanner     # after every update; the first time downloads about 3 GB
```

**From DNS.** Export the zone at your DNS provider as a zone file (BIND format) and save it as `private/zone.txt`. This takes the names with an A, AAAA or CNAME record, and leaves out wildcards and names such as `_dmarc`. It asks no server anything. Put your domain at the end:

```bash
docker compose run --rm -T --no-deps --entrypoint python easm -c '
import dns.zone, json, sys
zone = dns.zone.from_text(sys.stdin.read(), origin=sys.argv[1], relativize=False, check_origin=False)
for name, node in sorted(zone.items()):
    if any(label[:1] in (b"_", b"*") for label in name.labels) or not {"A", "AAAA", "CNAME"} & {r.rdtype.name for r in node}:
        continue
    print(json.dumps({"host": name.to_text(omit_final_dot=True), "answer": "yes", "source": "zone export"}))
' example.com < private/zone.txt >> private/known.jsonl
```

Use an export, not another scanner. A list made by a scanner has the same gaps.

**From your clouds.** Once a target exists (step 2), *Assets → Cloud match* in the app lists commands for AWS, Azure and Google Cloud that only read. From what they print, put the public names and addresses that are yours into `private/hosts.txt`, one per line, then:

```bash
python3 -c '
import json, sys
for line in sys.stdin:
    if line.strip():
        print(json.dumps({"host": line.strip(), "answer": "yes", "source": sys.argv[1]}))
' "cloud export" < private/hosts.txt >> private/known.jsonl
```

**Then read it once.** Two kinds of names can't be found, and would only look like misses. Take them out, or remember them:

- names that lead nowhere any more: BBOT does not write down names that don't resolve
- names with a private address, such as `10.0.0.5`: the scanner drops them

## 2. Make a tenant and a target

```bash
make start
make tenant TENANT=acme TENANT_NAME="Acme Corp"
make invite TENANT=acme EMAIL=sam@example.com         # prints a one-time link for the owner
```

Open the link and create the account. Under *Settings → Targets*, press *Add target*:

| Field | Enter |
|---|---|
| Short name | `web`, or any other name. The commands below use it as `TARGET` |
| What may be scanned | your domain. Everything below it is included |
| Who gave permission, Until | your name, and a date soon after the test |
| Loudest scan allowed | *Standard* |
| Never touch, under *Off limits, hours and speed* | systems that can't take visitors |

Don't add single hosts from your list to the permission, and don't add or confirm assets before you have the numbers. A scan starts from those hosts, so finding them would prove nothing.

API keys for public sources are optional. They need `EASM_SECRET_KEY`, see [setup.md](setup.md#customers-and-accounts), and are entered under *Settings → Integrations*. Without them, the comparison lists the sources that were not asked.

## 3. Prove the domain

On the page of the target, press *Show the DNS record*. Add it at your DNS provider: type `TXT`, name `_easm-challenge.<your domain>`, value `easm-verify=...`. Then press *Check now*. DNS can take a while. Leave the record there, because it is checked every day.

Prove it this way even if you are the operator and could use `target approve`. Proof of a real domain has not been tested yet either.

## 4. Scan and compare

First with public sources and DNS only:

```bash
make scan TENANT=acme TARGET=web PROFILE=passive
```

The last line is `Done:` and the name of the scan. Compare that scan with your list:

```bash
make coverage TENANT=acme TARGET=web KNOWN=private/known.jsonl RUN=web.passive.20260101-120000
```

For a shared comparison, an analyst can open **Coverage → Import inventory**, upload the same `private/known.jsonl` and pick the scan under **Compare against**. Everyone on the target can see and export the list. **Replace list** overwrites the target’s previous reference inventory. Use `make coverage` for a one-off comparison that leaves the saved list untouched. Neither method changes scan permissions. See [Measure coverage](analyst.md#measure-coverage) for other file formats.

Look at the result before you go on. Then the scan that also visits the websites, and both together:

```bash
make scan TENANT=acme TARGET=web PROFILE=standard
make coverage TENANT=acme TARGET=web KNOWN=private/known.jsonl
```

Without `RUN`, the newest finished scan of each profile counts, as on the page. The second scan also starts from what the first one verified, so its own result is not what `standard` would find alone.

To end a scan, press stop in the browser or run `docker compose run --rm admin stop`, which stops the scans of all tenants until `docker compose run --rm admin resume`. Ctrl+C only ends the display.

If `make scan` ends with `Failed:`, there is nothing to compare. `docker compose --profile worker logs worker scanner` says more. Those logs contain your hosts, so keep them private too.

## 5. Read the result

| Line | Meaning |
|---|---|
| Found | On your list as yours, and a scan got there by itself. An address also counts if a name that was found leads to it |
| Given | The scan started from it: your domain itself, or an asset that somebody confirmed. No merit |
| Missed | Yours and covered by the permission, but not found |
| Not allowed | Yours, but outside the permission of today or off limits, so no scan looks for it. Cloud addresses often are, because a domain does not cover them |
| Found all the same | Your list says `no`, and the scan has it as an asset |
| Found, but not on the list | To review. It may be a mistake, or something you forgot |

Below that is **What the scans could not see**. Read it before you blame the scanner for a miss:

- **A module failed.** The scan proves nothing about what that module looks for. Scan again, then compare.
- **A module did not run,** for example for lack of an API key. The gap is known.
- **Nothing is listed.** Then it is probably a true miss, and worth an issue without your real names in it.

Two more reasons for a miss are never listed there. Neither `passive` nor `standard` guesses names, so a name that no public source, DNS record or page mentions stays hidden. And a module that hit an error but kept going does not count as failed.

## 6. Turn the review into answers

This writes what is not on your list as lines with an empty answer:

```bash
docker compose run --rm -T --entrypoint python easm /app/scripts/coverage.py \
  --tenant acme --target web --review - < private/known.jsonl > private/review.jsonl
```

Look every host up in your DNS and clouds, and write `yes` or `no`. Delete the lines that you can't answer. Then add the rest and compare again:

```bash
cat private/review.jsonl >> private/known.jsonl
make coverage TENANT=acme TARGET=web KNOWN=private/known.jsonl
```

A line without an answer is refused with its number, so nothing slips in unread. Every `yes` you add this way was found by the scan, so *Found* grows without the scan getting better. To compare two scans, use the same list for both.

With `--json` instead of `--review` you get everything, for a program. Keep that file in `private/` too.

Once you have the numbers, confirm or reject the assets in the app. Later scans start from the confirmed ones.

## What to report back

The counts of both comparisons, the blind spots, how long each scan took, and anything that broke. Leave out hosts, addresses and the name of the domain.
