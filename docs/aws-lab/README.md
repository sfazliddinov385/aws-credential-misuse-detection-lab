# Live AWS lab

A small real AWS account is being used to collect real CloudTrail logs for a test on real data. This page is the evidence that the lab exists and is recording. The test itself has not been run yet.

## What is in the account

- A CloudTrail trail, `canarypulse-trail`, that records management events in all regions and saves them to S3.
- Three small scheduled jobs, each with its own role and its own narrow permissions:
  - `lab-deploy` runs every 8 hours. It lists functions, checks stacks, tags a bucket and writes one setting.
  - `lab-logship` runs every hour. It lists log groups and streams, creates a log stream and reads alarms and metrics.
  - `lab-app` runs every 2 hours. It reads one setting and lists buckets, tables and queues.

The jobs exist to build a history of normal activity. The detection rules need 7 days of history before a role counts as known, and an action must be seen on 2 different days to count as normal.

## Evidence, 4 December 2026

### 1. The trail

![CloudTrail trail](aws-1-cloudtrail-trail.png)

What this shows: CloudTrail is the service that records who did what in an AWS account. This is the list of trails in the account. There is one, `canarypulse-trail`. "Multi-region trail: Yes" means it records activity in every AWS region, not only Ohio. The last column is the S3 bucket where the log files are saved.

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

**The fix.** Address ranges can now be named. `canarypulse detect` and `canarypulse baseline` take `--aws-ranges ip-ranges.json`, AWS's published list of its own ranges, and label a caller inside AWS as `aws:<region>` in place of its /24. An inventory file can name a site's own ranges under `networks`. A role that always runs in one AWS region then has one familiar network, and the same role appearing from AWS ranges in another region is still new. For the Splunk searches the same change is a CIDR lookup in place of the /24 expression in detections/cloudtrail.spl. That Splunk form is described in docs/splunk-parity.md and has not been run.

The measurement after the fix will be added here.

## What happens next

After a week of history: plant a canary key, run a standard attack tool and a local AI agent against the account, export the logs, run the rules on them in Python and in Splunk, and report what was caught and what was missed.

Nothing on this page is a detection result.
