# Live AWS lab

A small real AWS account is being used to collect real CloudTrail logs for a test on real data. This page is the evidence that the lab exists and is recording. The test itself has not been run yet.

## What is in the account

- One CloudTrail trail that records management events in all regions and saves them to S3.
- Four small scheduled jobs, each with its own role and its own narrow permissions. The screenshots below were taken on the first day, when there were three:
  - `lab-deploy` runs every 8 hours. It lists functions, checks stacks, tags a bucket and writes one setting.
  - `lab-logship` runs every hour. It lists log groups and streams, creates a log stream and reads alarms and metrics.
  - `lab-app` runs every 2 hours. It reads one setting and lists buckets, tables and queues. From 9 December it also lists topics, keys and event rules, so the history holds a job whose work changed.
  - `lab-audit` runs every 3 days. It was added after the screenshots, to give the history a job that runs rarely.
- A real deployment pipeline. A GitHub Actions workflow signs in to the account with a short-lived token (no stored key), reads and writes one bucket tag and writes one setting. The `lab-deploy` job writes the same tag, so the two overwrite each other, the way two deploy tools sharing one resource would. It runs on every push and on a schedule. GitHub does not always start scheduled runs on time, so its rhythm is uneven.
- A real person. The account owner signs in with the AWS command line and does ordinary read-only work, in short sessions on separate days. So far these are from a home network. Sessions from a phone hotspot are planned.

The jobs exist to build a history of normal activity. The detection rules need 7 days of history before a role counts as known, and an action must be seen on 2 different days to count as normal.

## Evidence, 4 December 2026

### 1. The trail

![CloudTrail trail](aws-1-cloudtrail-trail.png)

What this shows: CloudTrail is the service that records who did what in an AWS account. This is the list of trails in the account. There is one. Its name is covered in the picture because it still carries the project's old name, and AWS cannot rename a trail. "Multi-region trail: Yes" means it records activity in every AWS region, not only Ohio. The last column is the S3 bucket where the log files are saved.

Why it matters: without a trail, AWS keeps only a basic 90-day history and saves no files. The detection rules read those files, so nothing else in this lab works until this is on.

### 2. Events recorded by AWS

![CloudTrail event history](aws-2-event-history.png)

What this shows: the event history, which is AWS's own record of recent activity. Each row is one action. "Event name" is what was done, "Event time" is when, "User name" is who did it, and "Event source" is which AWS service was called. The rows with `lab-deploy`, `lab-logship` and `lab-app` are the three lab jobs doing their work. The rows with a long ID are the account owner working in the browser.

Why it matters: this is the proof that the lab jobs are real and that AWS is recording them. These recorded actions are what "normal" will look like when the attack test runs.

### 3. The three lab functions

![Lambda functions](aws-3-lab-functions.png)

What this shows: Lambda is the AWS service that runs small pieces of code on a timer. These are the three functions behind the lab jobs. Each one runs under its own role, so each one shows up in the logs as a different identity.

Why it matters: an account with several identities doing different jobs looks like a small company. One person typing commands does not, and the rules are meant to be tested against the first kind.

## First finding from the real logs, 9 December 2026

After six days the trail held 4,444 events. A summary of them showed a flaw in one rule before any attack was run.

| Role | Events | Different addresses | Different /24 blocks |
| --- | ---: | ---: | ---: |
| `lab-logship` | 788 | 190 | 189 |
| `lab-app` | 435 | 111 | 109 |
| `lab-deploy` | 237 | 35 | 34 |

These jobs run inside AWS, and AWS sends each run out from whatever address is free. The rules labelled a network by its /24 block, so each role appeared to arrive from a new network on almost every run.

The rules were then run over these logs as a diagnostic, with the 7-day warm-up waived because the lab was only six days old. On each of the four days checked, nearly every event from the lab roles was marked as coming from a new network (148 of `lab-logship`'s events on 7 December, for example). That is a false signal on ordinary work. It did not turn into a page on the lab roles on those days, because a page needs a second signal and none joined it. One page was raised on 10 December, on the account owner's console session, which that evening changed a role's trust policy and used several services for the first time, from new addresses. That page describes what happened.

The simulated benchmark could not show this. Its jobs were given a small, fixed set of addresses.

**The fix.** Address ranges can now be named. `credwatch detect` and `credwatch baseline` take `--aws-ranges ip-ranges.json`, AWS's published list of its own ranges, and label a caller inside AWS as `aws:<region>` in place of its /24. An inventory file can name a site's own ranges under `networks`. A role that always runs in one AWS region then has one familiar network, and the same role appearing from AWS ranges in another region is still new. For the Splunk searches the same change is a CIDR lookup in place of the /24 expression in detections/cloudtrail.spl. That Splunk form is described in docs/splunk-parity.md and has not been run.

**Before and after.** The same check was run again on the same logs with `--aws-ranges` turned on (commit `4c01c5c`, warm-up still waived). The counts are events from the three scheduled lab roles that were marked as coming from a new network.

| Day (UTC) | Lab role events marked new, before | After |
| --- | ---: | ---: |
| 7 December | 246 | 0 |
| 8 December | 246 | 0 |
| 9 December | 285 | 0 |
| 10 December (part day) | 69 | 0 |

1,459 of the 1,854 events now carry the one label `aws:us-east-2`. The page on the account owner's session on 10 December is still raised, on two signals in place of three.

Two things are still marked new after the fix, and both are left as they are:

- `lab-audit` on 8 December (11 events). It runs every three days, and that was only its second day. A network is not familiar until it has been seen on two different days, so the rule is working as written.
- The GitHub pipeline (12 to 24 events a day). GitHub's runners are not inside AWS and use a different address on most runs, so this is the same flaw from a different provider.

**Second fix, same day.** `--github-meta meta.json` takes GitHub's published address list and labels its hosted runners `github:actions`. Run again on the same logs with both lists on, the pipeline's events marked new went from 12, 24, 24 and 1 on the four days to 0 on each. The only events still marked new are `lab-audit` on its second day and the account owner's own session, and the page on that session is still raised.

**What this fix costs.** A wide label is easier to hide inside. An intruder who uses a stolen key from a machine in the same AWS region, or from their own GitHub runner, now arrives from a network the role already knows, where the /24 label would have marked them as new. The other signals do not depend on the network and still apply. A site that knows its own exit addresses should name those exact ranges in the inventory file under `networks`, which win over both lists. The simulated benchmark gives an estimate of the cost. It has a slice of attacks run from inside the victim's own network, which is what a wide label turns a same-region attacker into: 109 of 153 of those were caught (71%), against 409 of 447 (91%) for attacks from a different network. So for a role that runs inside AWS, an attacker in the same region is caught about 20 points less often. That is an estimate from made-up data, not a measurement on this lab. The blind attack test includes attacks from inside the same region to measure it directly.

## Second finding from the real logs, 15 December 2026

The account owner's home connection uses IPv6 some of the time, and it hands his PC a different IPv6 address every day.

| Day (UTC) | Events from IPv6 | Address ends in |
| --- | ---: | --- |
| 5 December | 15 | `d4f5:92be:2a55:8470` |
| 10 December | 6 | `507c:f97c:b060:5e7a` |
| 12 December | 3 | `7040:7350:c7fb:3632` |
| 15 December | 1 | `51b4:c4a4:6b01:2d3c` |

The first half of the address, `2600:1702:5410:c280`, is the same on all four days. That half names the home network. The rules labelled an IPv4 caller by its /24 block but labelled an IPv6 caller by its whole address. So this one home network counted as four different networks, and it could never become familiar, because a network has to be seen on two different days.

Only 25 events are involved so far, and none of them raised a page. But the flaw does not go away with time. Every day this user worked over IPv6 would have added one "new network" mark, and one more signal on the same session would have paged on the account's own owner.

**The fix.** An IPv6 caller is now labelled by its /64, which is the first half of the address. With that label the four addresses above are one network, `2600:1702:5410:c280::/64`. It was seen on 5 and 10 December, so from 12 December it counts as familiar.

This fix is in the Python importer only. The Splunk search in detections/cloudtrail.spl still labels an IPv6 caller by its whole address. That difference is written down in docs/splunk-parity.md and has not been closed.

## A limit the hotspot sessions showed, 17 December 2026

The account owner worked from a phone hotspot on two days. The plan was that two days would make the hotspot a familiar network. It did not work, because the phone carrier gave a different address each time:

| Day (UTC) | Hotspot address |
| --- | --- |
| 15 December | `68.23.133.200` |
| 17 December | `69.211.179.42` |

These are in different address blocks, so the rules see two unrelated networks. A user on a phone hotspot will get one "new network" mark on every session. That mark alone does not page, because a page needs a second signal. This is left as a known limit. Grouping a whole phone carrier into one network would be far too wide to mean anything.

## The trap key

A user named `svc-backup` was created on 17 December with one access key and no permissions at all. Nothing uses it, so any use is an alarm. Its key ID and ARN are registered in [inventory.json](inventory.json). The secret half of the key is kept off this repository.

## What happens next

After a week of history: plant a canary key, run a standard attack tool and a local AI agent against the account, export the logs, run the rules on them in Python and in Splunk, and report what was caught and what was missed.

Nothing on this page is a detection result.
