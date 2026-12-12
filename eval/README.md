# Evaluation protocol

Twenty independent synthetic accounts each contribute 30 days. Tuning uses seeds 0–9. All reported quality metrics use seeds 60–69, which no design or tuning step has seen. The 30-day warm-up is outside scored exposure.

Five earlier held-out sets are retired. Each was looked at, something was changed because of it, and it can no longer be called unseen.

| Seeds | What happened | What changed afterwards |
| --- | --- | --- |
| 10–19 | Inspected while the network, model and sensitive-operation signals and the daily view were designed. | Those signals. |
| 20–29 | 513 of 600 incidents at 0.77 false pages a day, but 7 pages in 4,500 routine Terraform, CI and controller sessions. Failed the routine-automation gate. | The machine-paced-role rule. |
| 30–39 | 518 of 600 incidents at 0.68 false pages a day, with every session on its own credential. Passed, and was the published result for a while. | Long-lived shared keys were added to the benchmark, which makes it harder. |
| 50–59 | 522 of 600 incidents at 0.64 false pages a day, after the fixes below. Passed. Then a real case replayed from a public report showed the rules could not see one source using several credentials a little each. | A cross-credential signal, a matching group of test incidents and a matching benign job. See "One source, several credentials". |
| 40–49 | First shared-key run: 492 of 600 incidents at 1.04 false pages a day. Failed the false-page gate of 1.0. | Shared-key jobs now run at their real daily count, the daily view links unfamiliar networks to other new activity, the daily view is re-run hourly in the replay, a page only counts for an incident if it came after the intruder's first action, and tuning stops at 0.8 false pages a day. |

## What the generators may and may not do

Benign jobs and injected incidents draw API names from one catalog (eval/catalog.py). Both get their stage from the shared `stage_for` mapping and their history flags from the same enrichment. A generator never sets a stage, a novelty flag or any other detector input by hand, and a test enforces this.

Each account has 29 roles across eight kinds. Each role has its own set of calls, including a few it rarely uses. Ten job types that run on short-lived session credentials are generated five times a day each, so rare jobs get enough samples, and are weighted back to their real frequency when false pages are counted. The three job types that run on long-lived keys (ordinary developer work, engineers debugging permissions and gateway tenants) are generated at their real daily count of 20, 3 and 20, so each key has a realistic day. The thirteen types are: Terraform applies, CI deploys, controllers, a posture scanner, new pipelines with no history, Terraform runs that add a module, engineers debugging permissions, SDK retry storms, incident responders, region failovers, ordinary developer work, gateway tenants and unregistered feature rollouts, where an application role starts using services it never used. Session sizes run from 10 to 900 events. About 8% of benign sessions carry names that resemble framework labels, and 2% of scanner runs use a name that matches the label pattern.

Normal work also shows up on unfamiliar networks. Half the CI roles run on hosted runners. Engineers have a home provider, 10% of their sessions add a hotspot, and 5% come from two or three new networks while travelling. A failover arrives from two or three new addresses. Gateway tenants change a NAT address in 3% of sessions and move to a new NAT pool in 2%.

An incident steals one existing developer role, CI role or gateway key. Half the CI incidents, a fifth of the developer incidents and a tenth of the gateway incidents run from inside the victim's own network, so the network signal cannot see them. Its parameters are pace, number of actions (20 to 94), services touched (2 to 8), share of calls inside the stolen role's own set, source networks (1 to 10 of 60), self-label (35% of incidents, in the user agent, the session name or created resource names), persistence, and whether the caller retries with a neighbouring call after a denial (85%). GetCallerIdentity comes first in 80% of cloud incidents, later in 10% and never in 10%. Registered bait is exposed in half the incidents and used in a quarter of those, the share one published study reports. A bait touch is a separate credential on the decoy sensor.

## One source, several credentials

A replay of a real intrusion (docs/real-case-cyberstrikeai.md) raised no page: one address used eight identities for one to three calls each. Three things were added because of it.

- A ninth signal, `shared_new_source`: for each network and UTC day, the number of roles with history for which that network is new. Three or more page. It is re-run hourly in the replay like the daily view.
- A second group of incidents. Every third day in each account, one source tries two to eight stolen engineer and CI credentials. Each gets a GetCallerIdentity, 40% also read a secret, and 15% also make one burst of 20 to 60 identical reads. 70% use one address and the rest two. These incidents are reported on their own. They are not part of the 600, because they have a different shape and adding them would change what the headline number means.
- A benign job that looks the same from the network side. Three to six engineer and CI roles start working from one new office address on the same day. It is generated on one day in five and weighted back to about once every three weeks. Half are registered as planned change and are a lead, the other half page.

The signal was designed after looking at the real case, so the replay result is not evidence that it works. The held-out result on this group is.

## History and poisoning

Role history learns from every delivered event, including undetected incidents. An operation, network or model becomes familiar only after two distinct days of use inside 30 days. A single intrusion therefore cannot teach the baseline its own calls. Repeated undetected intrusions on the same role could, and this benchmark does not separate that effect.

## Shared keys

Engineers and gateway tenants hold one long-lived key per role. Every session of that role presents the same credential ID, and an incident that steals a developer or gateway credential presents it too. Incidents start at a random time of day, so an intruder can be active minutes after the owner, or at the same time. Two thirds of incidents are on shared keys. CI, Terraform, controller, application and responder roles get a fresh session credential per run, as they do with OIDC or instance roles, and a stolen CI session is its own credential.

Ground truth follows the credential, the way an alert does. All events on one credential are merged in time order and split on the five-minute idle gap. A session that holds any intruder event is an incident session, even when most of it is the owner's work.

A page only counts as finding an incident if it was raised after the intruder's first action reached the detector. A session or a day that was already paging on the owner's activity alone did not find the intruder. In the daily view such a page is counted as a false page.

## The daily view

Every signal is computed twice: per five-minute credential session, and per credential per UTC calendar day. The daily view counts only the signals that do not depend on speed: unfamiliar services, anchored labels, unfamiliar model use and sensitive first use. Two of them page. Unfamiliar networks count in this view only when something else new came from those networks. Without that link, an engineer who worked from a hotel in the morning and changed an IAM policy from the office in the afternoon would page, and on shared keys at a realistic daily volume that happened often enough to break the false-page budget.

The replay re-runs the daily view for each credential at every hour in which one of its events arrived, over the day so far, the way an hourly scheduled search would. A slow incident is therefore found up to an hour after its second signal arrives, plus CloudTrail delivery.

## False pages per day

Each job type's page rate is measured per session. The headline multiplies those rates by a declared daily mix (`per_day` in eval/benign/archetypes.py, about 108 sessions a day) and sums them. For the three job types on long-lived keys the generated count equals the mix, so this is a plain count per day. A daily-view page on a credential with no intruder that day is one false page, assigned to the day's first session. The mix is an assumption about one small organization. The per-job table in results/summary.md lets a reader apply a different mix.

A page is a registered canary, or two agreeing signals on a role with history outside a registered change window. Two agreeing signals on a cold role, or wholly inside a registered change window, are a lower-severity lead. This is the same rule report/packet.py applies. 80% of Terraform module additions are generated with a registered change.

## Units

Recall counts injected incidents, each once. An incident is found when any of its credential sessions pages. Session-level detail stays in results/held-sessions.json. Slow incidents split into many single-event sessions, so session counts are not a useful recall denominator.

## Sessions and evidence

The evaluator freezes its input at each poll. CloudTrail records have whole-second event times and triangular arrival lag (60 s minimum, 270 s mode, 570 s maximum). Local sensors have zero simulated transport lag. CloudTrail polls every minute, local sensors every second. Distinct credential sessions split on an event-time idle gap greater than five minutes. A gap of exactly five minutes stays in the session.

The ground-truth scorer independently splits the complete event timeline into credential sessions. For each visible prefix, the detector calculates its own session boundaries and evidence. Only after the predicates run is the resulting alert attributed to the complete session containing its first evidence timestamp. SQL session numbers can change after late events arrive. One hit credits exactly one complete session. The separate incident report rolls first detections across all sessions of an injected incident. Wilson 95% intervals describe the sampled incidents; the shared generator limits independence.

## Tuning and comparisons

The tuning grid in detections/thresholds.yml covers every adjustable behavioral operating threshold, including time windows, event and network minima, and ratios. A deterministic coordinate sweep visits all listed alternatives twice using the tuning seeds. At each step it favors zero pages on Terraform, CI and controller jobs, then a false-page budget of 0.8 a day, then incident recall, then fewer false pages. While a setting is over the budget, the sweep only tries to get back under it. The tuning budget is deliberately below the 1.0 gate applied to the held-out accounts: the seeds 40–49 run was tuned right up to 1.0 and came out at 1.04 on unseen accounts. The rate-only comparator cannot get under the budget at any setting, so it is reported at the setting that finds the most incidents.

The gate on routine automation changed once and the change is recorded here. It was zero pages on Terraform, CI and controller jobs. It is now at most one page per 1,000 such sessions on the held-out accounts. Zero pages across 4,500 held-out sessions cannot be assured by tuning on 4,500 others, and the seeds 20–29 run showed that. Tuning still aims for zero. The original 55-calls/minute comparator remains visible for comparison. The five-minute idle split, 30-day history, seven-day warm-up, CloudTrail two-second fast-gap definition, three-service/API minima and two-signal paging rule are fixed requirements of the design. Poll schedules, propagation and owner review describe the environment.

All full reproductions verify that the deployed YAML values equal the training selection. Session-level ablation removes one detector at a time. Cohort, per-session and per-incident values are available in evaluation.json, held-sessions.json and held-incidents.json. Three charts are drawn from held-incidents.json by eval/figures.py: incidents found at each pace against both rate rules, how often each signal fired at each pace, and incidents found or contained before the intruder's last action. Two more plot incidents found against the observed share of familiar calls (nearest 25 percentage points) and the distinct networks actually observed.

## Containment and censoring

Every incident reports the number of actions already observed on its event-time timeline at detection and at modeled containment, or the observed lower bound for a missed incident. Containment is accepted only when its entry, credential, active sessions and observed persistence paths have been accounted for in the dry-run graph. The simulated owner authorizes protected-role changes separately. Owner-review and propagation durations appear alongside the result. Delayed persistence evidence can extend containment time. Registering a decoy authorizes local action. A miss retains a null containment time and an explicit censoring flag.

External CloudTrail records never participate in tuning and have no 30-day history, so history-based signals cannot fire on them. results/public.json reports which signals fired per credential, including the 55-per-minute rate rule, on one real account hour (Invictus IR, Terraform plus Stratus Red Team) and three single-technique traces. The separate loopback model trace contains observed timings, and the comparison with the published AWS delay figures uses the published aggregates.
