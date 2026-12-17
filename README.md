# AWS credential misuse detection lab

This is a detection engineering project. It looks at AWS logs and tries to tell an AI-driven attacker using stolen credentials apart from normal automation. The tool in this repository is called CredWatch.

## The problem

Attack tools driven by AI models can now break into a cloud account and act in seconds. The usual defense is a rate limit: raise an alarm when one account makes too many calls too fast.

That does not work well. Normal tools such as Terraform and CI pipelines are just as fast, so a rate limit fires on them all day.

CredWatch asks a different question. It does not ask "is this fast?" It asks "is this account doing things it has never done before, and does it keep trying new things after being told no?"

## Results

<!-- results:start -->

| Method | Fast attacks caught | Slow attacks caught | All attacks caught | False alarms per day |
| --- | --- | --- | --- | ---: |
| CredWatch (all rules together) | 201 of 242 (83%) | 209 of 239 (87%) | 518 of 600 (86%) | 0.7 |
| Simple rate limit, best setting | 187 of 242 (77%) | 28 of 239 (12%) | 216 of 600 (36%) | 85.2 |
| Simple rate limit, 55 calls a minute | 17 of 242 (7%) | 4 of 239 (2%) | 21 of 600 (4%) | 59.9 |

These numbers come from a test on 8.2 million made-up log events across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and scored on 10 others that were never used for tuning, which held 600 planted attacks and 28,156 normal sessions. In two of every three attacks the attacker uses a long-lived key that its real owner also uses that day. A fast attack leaves 2 seconds or less between actions, or copies the timing AWS published for a real case. A slow attack waits a minute or more between actions. False alarms per day assumes the daily workload of a small company. A fast attack that is caught is typically flagged 3 minutes after it starts, most of which is AWS delivering its logs. A slow one takes about 40 minutes, because its evidence builds up over the day.

A second kind of attack is counted on its own: one attacker trying several stolen keys a little each, the shape of a real break-in this project first missed. CredWatch catches 81 of 100 of those. Without the signal that looks across keys it catches 35 of 100.

Catching an attack is not the same as catching it in time. Of the 242 fast attacks, 201 were caught, but only 100 were caught before the attacker's last action. A fast attack can be over before AWS has delivered its logs, and no rule that reads those logs can fix that. A trap key reports at once, but only when the attacker touches it.

<!-- results:end -->

![Line chart: CredWatch catches 78 to 93 percent of attacks at every speed. A rate limit catches the fastest attacks and almost none of the slow ones.](eval/results/recall-by-delay.png)

**How to read this**

- CredWatch catches about 86 of every 100 attacks, fast or slow, and raises less than one false alarm a day.
- A rate limit catches about three in four fast attacks and about one in ten slow ones. It also raises about 85 false alarms a day. No team can work with that.
- Slow attacks are caught because the project also looks at each credential over a full day, using signals that do not depend on speed.
- Most of the test attacks are the hard kind: the attacker steals a key that its real owner keeps using the same day. 348 of 400 of those are caught.
- A second kind of attack, one attacker trying several stolen keys a little each, is caught 81 times in 100. Before a signal was added for it, that was 35 in 100.

**Caught is not the same as caught in time**

![Bar chart: of 242 fast attacks, 201 were detected, 100 were detected before the last action and 48 were contained before it. For slow attacks the three numbers are almost equal.](eval/results/caught-in-time.png)

[Full results](eval/results/summary.md) · [Terminal recording](docs/demo.cast)

## What it does not do

- All attack numbers come from made-up data. The rules for making that data are in the [test method](eval/README.md).
- **It missed a real case at first, and still misses part of it.** A real AI-run AWS break-in from October 2026 was rebuilt from a public report and replayed. The first time, CredWatch raised no alarm. The attacker used eight stolen identities for one to three calls each, and the rules only looked at one identity at a time. A signal that looks across identities was added because of this. It now raises an alarm on two of the attacker's four active days. It still misses the other two: a day with only one identity, and the attacker's return two weeks later, by which time the history had learned the attacker's address. [What happened and why](docs/real-case-cyberstrikeai.md)
- About 14 of every 100 attacks get through. Most of them use only the stolen account's normal calls and leave no name tag.
- When the attacker works from inside the victim's own network, it catches 109 of 153. From outside it catches 409 of 447.
- Stolen AI gateway keys are the weakest case: 159 of 200 caught.
- Some normal work sets it off. A team shipping a new feature without telling anyone raised an alarm in 401 of 1500 sessions. An engineer fixing a permission problem did so in 112 of 831. Several people moving to a new office on the same day raises one too, unless the move was registered first.
- Slow attacks are caught slowly. The typical one is flagged after 40 minutes, and one in ten takes more than 6 hours.
- An attacker who uses only one or two stolen keys lightly is still mostly missed: 4 of 15 in the test.
- Shared keys are tested, but only at the volume of a small company: about three sessions a day on each engineer key. A busier key gives the daily view more chances to raise a false alarm.
- An earlier version of this test failed its own false-alarm limit (1.04 a day against a limit of 1.0). The rules and the test were fixed and re-run on accounts never seen before. The failed run is recorded in the [test method](eval/README.md).
- On [one hour of real logs](eval/results/public.json) the rate limit fired on a real Terraform account. Most CredWatch rules could not run there, because they need 30 days of history.
- The Splunk check uses small test files, not a full log index.
- Real logs from a live AWS lab showed a flaw the test data could not: jobs that run inside AWS leave from a different address almost every run, so the "new network" signal fired on nearly all of their normal work. It is fixed by naming AWS's and GitHub's own address ranges. The cost is that an intruder inside the same AWS region no longer looks new by network alone, and the simulated test puts that cost at about 20 points for that one kind of attack (71% caught against 91%). The real cost is not measured yet. The Splunk version of the fix has not been run. [What was found](docs/aws-lab/README.md)
- A touched trap tells an analyst that someone used the decoy. It does not say which real credential is in trouble. The test gives the trap credit for an attack because the test knows which attack touched it, and a real analyst would not know that yet.
- The tarpit is measured against a script on one machine. Nobody knows how a real attacker reacts to it.
- The AI agent timing test is one short run on one machine.
- It can say an account is behaving oddly. It cannot prove an AI agent is behind it.

## How it works

**1. Nine signals.** Each one looks for one kind of odd behavior.

| Signal | What it looks for | Works on slow attackers |
| --- | --- | --- |
| Decoy credential use | Someone used a fake key that was planted as a trap | Yes |
| Unfamiliar API calls | An account suddenly uses many services it never used in 30 days | Yes |
| Unfamiliar networks | An account shows up from networks it has never used | Yes |
| Unfamiliar sensitive call | An account does something powerful for the first time, such as making a new key | Yes |
| Unusual AI model use | An AI gateway key asks for a model its owner never uses | Yes |
| Tool name in logs | Attack tools that label their own work, such as `pentest-i041` | Yes |
| New network across roles | One address that is new to three or more identities on the same day | Yes |
| New attempt after denial | An account is refused, then at once tries something a little different | No |
| Machine-like timing | Looking around, then making changes, in fast bursts with pauses | No |

![Grid: how often each signal fired at each attack speed. Unfamiliar networks and unfamiliar sensitive calls fire most often. The two speed-based signals only fire on fast attacks.](eval/results/signals-by-speed.png)

**2. Two must agree.** A trap being touched raises an alarm on its own. So does one new address showing up on three or more identities in a day. Anything else needs two signals on the same credential. One signal alone is only a lead to look into.

**The daily view.** Signals are checked twice: inside short sessions, and across the whole day for each credential, re-checked every hour. A patient attacker who waits an hour between steps is caught by the daily check. In the daily view a new network only counts when something else new was done from that network. Otherwise an engineer who works from a hotel in the morning and changes a permission from the office in the afternoon would look like an attacker.

**3. History per role.** The project learns what each role normally does. A call counts as normal only after the role has used it on two different days.

**4. Safe response.** It never locks out a shared CI role or an emergency account by itself. It writes a plan and asks a person. It also checks that the plan closes every path the attacker has, and counts the CI jobs the plan would break.

**5. No AI in the decision.** The detection and response code uses fixed rules. A language model is used only in one test, to act as a harmless agent.

Each signal has its own folder in [detections/](detections/) with a write-up, the Splunk query, the SQL query and test cases.

## Try it

You need Python 3.11 or newer.

```shell
python -m pip install -e ".[dev]"
python -m pytest -q
credwatch demo --out .local/case
credwatch demo --case ci
```

To rebuild every number and chart from scratch (about 20 minutes, needs git):

```shell
python reproduce.py
```

To check your own CloudTrail file:

```shell
credwatch detect my-cloudtrail.json --history earlier-trail.json --out .local/review
```

To get Splunk searches that read raw CloudTrail events, plus the history files they need:

```shell
credwatch baseline last-30-days.json --out lookups
credwatch query correlation spl --source cloudtrail
```

More commands: `credwatch --help`.

## How it was checked

- **Tests.** 63 automated tests cover the signals, the response rules, the tarpit and the data generator.
- **Splunk.** All eleven queries were run in a real Splunk container and gave the same rows as the SQL version. A broken copy of each was correctly rejected. The eleven searches that read raw CloudTrail records were checked the same way and matched the Python importer. [How to run it](docs/splunk-parity.md) · [Saved result](eval/results/parity.json)
- **Fair scoring.** The test data never tells a signal the answer. Attacks and normal jobs are built from the same list of real AWS call names, and a test enforces this. The final numbers come from 10 accounts that were never looked at while the rules were being designed. Five earlier sets were looked at and thrown out, including one that failed. [Details](eval/README.md)
- **Repeatable.** Running the full test twice gives the same numbers.
- **Response rules.** Random inputs are thrown at the policy to confirm it never auto-locks a protected account. Four incomplete response plans are each shown to leave the attacker a way in. Install OPA 1.23.0 and Regal 0.43.0, then run `python scripts/check_policy.py`.
- **Traps.** `python scripts/check_bait.py` confirms the fake keys look real to two common secret scanners. [Trap setup, including a real AWS option](docs/deployment-notes.md)
- **A real case.** The steps of a real AI-run break-in, taken from a public report, are replayed through the rules. The first result was a miss, and a signal was added because of it. Both results are written up, and a test fails if the rules change and the saved result is not updated. [Write-up](docs/real-case-cyberstrikeai.md)
- **Tarpit.** After a trap is touched, every later request from that source is slowed, up to a fixed time budget. Against a script, it added 4.0 seconds over six requests. [How it works](docs/deployment-notes.md) · [Saved measurement](eval/results/local-sensor.json)
- **Agent timing.** A local model ran a small agent loop against the decoy. The saved run is short (four calls). A longer run of 50 calls is ready to record. [Measured gaps](eval/results/local-model-gaps.png)

## More detail

- [Test method](eval/README.md)
- [Threat model](docs/threat-model.md)
- [Log sources and timing](docs/data-sources.md)
- [Response rules](docs/containment.md)
- [Sources for outside claims](docs/claims-and-sources.md)
- [What was run and when](docs/spec-checkpoints.md)
- [Example case file](eval/results/example-case/case.md)
- [Live AWS lab for the real-data test (in progress)](docs/aws-lab/README.md)
