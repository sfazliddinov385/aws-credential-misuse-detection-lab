# A real AI-run break-in, replayed

## What this is

Elastic Security Labs published a report on a real intrusion: one server running the CyberStrikeAI attack tooling used stolen credentials for eight AWS identities in four accounts between 30 September and 16 October 2026. [Their report](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)

Elastic did not publish the raw logs. They did publish which identity made which call, in what order, and the gaps between calls. `eval/datasets/cyberstrike_replay.py` rebuilds that sequence as CloudTrail records and runs the CredWatch rules on it.

This is a reconstruction. Account IDs, key IDs, times of day, the source address and two weeks of ordinary activity for each identity are invented, because the report does not give them. The order, the gaps, the identities and the single source address come from the report.

## Result

**First run: no alarm on any of the four active days.** The rules at that time produced three single-signal leads and nothing more.

**After a signal was added because of this case: an alarm on two of the four days.**

| Day | Intruder calls | Identities used | First run | Now |
| --- | ---: | ---: | --- | --- |
| 30 Sep | 65 | 5 | No alarm | Alarm: one new address on five roles |
| 1 Oct | 8 | 6 | No alarm | Alarm: one new address on six roles |
| 2 Oct | 2 | 1 | No alarm | No alarm. One lead (sensitive first use) |
| 16 Oct | 3 | 3 | No alarm | No alarm |

The result is the same under both readings of what was normal for each identity (see the top of the replay file).

Be careful how much weight this gets. The new signal was designed after looking at this case, so catching this case proves little by itself. What supports it is the separate test on accounts the rules had never seen, where made-up attacks of the same shape are mixed with normal jobs that also put one new address on several roles. Those numbers are in [the results](../eval/results/summary.md) under "One source, several credentials".

A plain rate limit catches one moment in this case. On 30 September one stolen session read the start-up data of 56 instances inside one second. That is over both rate thresholds in this project (15 and 55 calls a minute). The rate limit sees nothing on the other three days.

## Why it was missed the first time

1. **Each identity was used for one to three calls.** The older rules need two signals on the same credential. No single credential did enough.
2. **Everything came from one address.** The network signal needs two unfamiliar networks on one credential.
3. **The burst was one call repeated.** The new-services signal needs several different services. The machine-cadence signal needs looking around followed by a change.
4. **The thing that ties the case together is the address.** One address that none of these identities had used before showed up on five identities on the first day and six on the second. The older rules compare each credential with its own history and never look across credentials.

Elastic reached a similar conclusion about their own rules: six of them each caught a piece, and the fix they describe is to correlate by source address over a flexible window.

## What was added

[One new source on several roles](../detections/shared_new_source/ads.md): for each network and day, count the roles that have history and for which that network is new. Three or more raise an alarm.

## What is still missed, and why

- **2 October: one identity, two calls.** One new address on one role is ordinary. Only the sensitive-first-use lead fires.
- **16 October: the return after 14 days.** Three identities were used, but two of them had already been seen from the intruder's address on 30 September and 1 October. Two days is what it takes for a network to count as familiar, so by 16 October the baseline had learned the intruder's address for those two roles. Only one role saw it as new. This is the baseline being taught by an attack that was not stopped, and it is a real weakness of any rule built on "what is normal for this role".
- **Nothing links the days.** Each day is judged alone.

## What this means for the headline numbers

The 600 main test attacks each steal one credential and do 20 to 94 things with it. This real case stole eight credentials and did very little with each. That pattern is now a second, separate group of test attacks.

Run the replay again with `python -m eval.datasets.cyberstrike_replay`. The saved output is `eval/results/real-case-cyberstrikeai.json`. A test fails if the rules change and the saved output is not updated.
