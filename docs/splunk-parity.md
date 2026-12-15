# Reproduce the Splunk checkpoint

The record in eval/results/parity.json comes from a run on 4 December 2026 that covers all eleven searches and, through `--raw`, their raw CloudTrail versions. Re-run the command below after any change to a query or fixture.

Install Python 3.11+ and Docker with Linux containers. From the repository root run `python -m pip install -e ".[dev]"`. The harness uses a pinned official Splunk Enterprise image and a temporary instance. It binds the management API only to a random loopback port, generates an ephemeral password and removes its own volumes afterward.

After accepting the current [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), set the two environment variables specified by the [image maintainers](https://github.com/splunk/docker-splunk). In PowerShell:

```powershell
$env:SPLUNK_START_ARGS='--accept-license'
$env:SPLUNK_GENERAL_TERMS='--accept-sgt-current-at-splunk-com'
python scripts/parity.py --negative-control --raw --out eval/results/parity.json
```

On Linux export the same variables. For GitHub Actions configure repository variables with those two names and values after accepting the terms. Each search indexes a unique normalized NDJSON fixture, waits for the expected row count and compares sorted actor/evidence pairs with DuckDB. Positive actor checks keep empty-equals-empty results from passing. The negative control executes a search modified to drop every result and requires the comparator to reject it. This exercises independent session aggregation and threshold logic in both engines. Historical enrichment is a shared upstream Python boundary.

Each detector contains an SPL or SQL template. To print runnable text, use the CLI query command. Splunk expects normalized JSON events of sourcetype _json. This sourcetype already extracts JSON fields. Additional spath extraction can create multivalue copies and change numeric predicate results. Evidence aggregation is fixture-scale; high-volume deployment needs its own Splunk search limits and capacity tests.


The Ubuntu workflow also runs locally with act. For a Docker Desktop environment, select an Ubuntu runner image with Docker Compose and pass the two license-acceptance repository variables as act variables. In a containerized runner the management request travels over HTTPS on the Splunk container's loopback interface. Both transports execute the same REST searches. A normal hosted job uploads its sorted comparison rows as an Actions artifact.

The local workflow ran twice against separate checkouts. The original run compared all seven queries and exited successfully. Inverting the canary predicate caused the same job to exit with code 1 and report `SPL evidence differs from SQL`. [Local execution record](../eval/results/local-workflow.json)

## Searches that read raw CloudTrail

`credwatch query correlation spl --source cloudtrail` prints a search that starts from raw CloudTrail events (the `aws:cloudtrail` sourcetype of the Splunk Add-on for AWS, or any sourcetype that extracts the JSON fields). The first part, detections/cloudtrail.spl, rebuilds the same fields the Python importer produces: the role behind an assumed-role session, the credential, the stage of each call, sensitive operations, denials and a default network label (the caller's /24).

Role history comes from three lookup files, written by `credwatch baseline history.json --inventory inventory.json --out lookups/`:

| File | What it holds |
| --- | --- |
| credwatch_roles.csv | Each role, whether it has a week of history, whether it is machine-paced |
| credwatch_history.csv | Each operation and network a role used on at least two of the last 30 days |
| credwatch_inventory.csv | Registered canary keys, and roles and user agents registered as planned change |

Copy them into a Splunk app's `lookups` folder and re-create them once a day. A site with its own address plan should replace the /24 label with a CIDR lookup of its offices, VPN ranges and CI runners.

The same applies to anything that runs inside a cloud provider. Real CloudTrail from the lab showed one Lambda job on 189 different /24 blocks in six days. The Python importer handles this with `--aws-ranges`. In Splunk, load AWS's ip-ranges.json prefixes into a lookup with `match_type = CIDR(ip_prefix)` and set `network` from it before the /24 fallback. That Splunk form has not been executed or compared with the importer.

IPv6 is a second difference. The importer labels an IPv6 caller by its /64. The Splunk prelude keeps the whole address. The fixtures hold no IPv6 callers, so the comparison above does not exercise this. On live data with IPv6 callers the two would disagree until the prelude is changed.

`python scripts/parity.py --raw` checks this path. It loads twelve days of made-up CloudTrail records through the Python importer to build the history, writes the lookup files into the Splunk container, indexes one more day of raw records, and requires each of the eleven searches to return the same credential and evidence rows as the importer and DuckDB. The day under review holds a stolen long-lived key used from two new networks, its owner's normal morning, two more credentials tried once each from the same source, a canary key, a self-labelled session, a planned release, a role with no session issuer and a record delivered twice. The fixture is eval/datasets/raw_fixture.py.

The arguments of a call are hashed from the raw `requestParameters` text in Splunk and from sorted JSON in Python. The two hashes differ, and only equality between consecutive calls is used, so results agree unless two calls send the same arguments in a different key order.
