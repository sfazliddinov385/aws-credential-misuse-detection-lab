# Held-out operating results

Recall counts injected incidents, each once. False pages per day apply the declared daily session mix in eval/benign/archetypes.py to each job type's measured page rate.

| Rule | Machine-pace incidents found (95% Wilson interval) | Slow incidents found | All incidents found | False pages/day |
| --- | --- | --- | --- | ---: |
| Combined | 201/242 (83.1%, 77.8%–87.3%) | 209/239 (87.4%, 82.6%–91.1%) | 518/600 (86.3%, 83.4%–88.9%) | 0.72 |
| Rate only (tuned) | 187/242 (77.3%, 71.6%–82.1%) | 28/239 (11.7%, 8.2%–16.4%) | 216/600 (36.0%, 32.3%–39.9%) | 85.23 |
| Rate only (55/min reference) | 17/242 (7.0%, 4.4%–11.0%) | 4/239 (1.7%, 0.7%–4.2%) | 21/600 (3.5%, 2.3%–5.3%) | 59.93 |

## Recall by pace

| Gap between actions | Incidents found |
| --- | --- |
| MadPot profile | 47/60 (78.3%, 66.4%–86.9%) |
| 0.1 s | 53/61 (86.9%, 76.2%–93.2%) |
| 0.5 s | 47/60 (78.3%, 66.4%–86.9%) |
| 2 s | 54/61 (88.5%, 78.2%–94.3%) |
| 5 s | 52/59 (88.1%, 77.5%–94.1%) |
| 15 s | 56/60 (93.3%, 84.1%–97.4%) |
| 60 s | 51/59 (86.4%, 75.5%–93.0%) |
| 180 s | 53/60 (88.3%, 77.8%–94.2%) |
| 600 s | 53/60 (88.3%, 77.8%–94.2%) |
| 3600 s | 52/60 (86.7%, 75.8%–93.1%) |

## Recall by entry and by visible giveaways

| Slice | Incidents found |
| --- | --- |
| Entry: ci_role | 170/200 (85.0%, 79.4%–89.3%) |
| Entry: developer | 189/200 (94.5%, 90.4%–96.9%) |
| Entry: gateway | 159/200 (79.5%, 73.4%–84.5%) |
| No self-label and no bait touched | 275/343 (80.2%, 75.6%–84.0%) |
| Machine pace, no self-label, no bait touched | 108/142 (76.1%, 68.4%–82.3%) |
| Retries after a denial: False | 78/97 (80.4%, 71.4%–87.1%) |
| Retries after a denial: True | 440/503 (87.5%, 84.3%–90.1%) |
| Runs from inside the victim's own network: False | 409/447 (91.5%, 88.5%–93.7%) |
| Runs from inside the victim's own network: True | 109/153 (71.2%, 63.6%–77.8%) |
| Stolen key is a long-lived key its owner also uses: False | 170/200 (85.0%, 79.4%–89.3%) |
| Stolen key is a long-lived key its owner also uses: True | 348/400 (87.0%, 83.3%–89.9%) |
| Medium pace (5 to 15 s) | 108/119 (90.8%, 84.2%–94.8%) |
| Slow pace (60 s or more) | 209/239 (87.4%, 82.6%–91.1%) |

## One source, several credentials

These incidents use two to eight stolen credentials for one to three calls each, sometimes with one burst of reads. They are separate from the incidents above.

| Slice | Incidents found |
| --- | --- |
| All rules | 81/100 (81.0%, 72.2%–87.5%) |
| Without the cross-credential signal | 35/100 (35.0%, 26.4%–44.7%) |
| Rate rule (tuned) | 63/100 (63.0%, 53.2%–71.8%) |
| Three or more credentials | 77/85 (90.6%, 82.5%–95.2%) |
| 2 credentials | 4/15 (26.7%, 10.9%–52.0%) |
| 3 credentials | 13/18 (72.2%, 49.1%–87.5%) |
| 4 credentials | 4/7 (57.1%, 25.0%–84.2%) |
| 5 credentials | 13/13 (100.0%, 77.2%–100.0%) |
| 6 credentials | 16/16 (100.0%, 80.6%–100.0%) |
| 7 credentials | 19/19 (100.0%, 83.2%–100.0%) |
| 8 credentials | 12/12 (100.0%, 75.7%–100.0%) |

223 of 600 incidents carried a self-label and 60 touched registered bait.

## Removing one signal

| Removed signal | Incidents found | Lost |
| --- | ---: | ---: |
| canary_tripwire | 510 | 8 |
| novel_service_fanout | 461 | 57 |
| error_pivot_cadence | 516 | 2 |
| machine_cadence_session | 518 | 0 |
| pooled_key_egress_abuse | 402 | 116 |
| self_label_fingerprint | 495 | 23 |
| unfamiliar_model_use | 432 | 86 |
| sensitive_first_use | 450 | 68 |
| shared_new_source | 514 | 4 |
| the daily view | 454 | 64 |
| the daily view and shared_new_source together | 446 | 72 |

## Legitimate jobs that paged

| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |
| --- | ---: | ---: | ---: | ---: |
| terraform | 8 | 0/1500 | 0/1500 | 1500/1500 |
| ci_oidc | 30 | 0/1500 | 0/1500 | 1500/1500 |
| controller | 24 | 0/1500 | 0/1500 | 1500/1500 |
| posture_scanner | 1 | 0/1500 | 0/1500 | 1500/1500 |
| new_pipeline | 0.2 | 0/1500 | 0/1500 | 1500/1500 |
| terraform_new_module | 0.5 | 18/1500 | 45/1500 | 1500/1500 |
| debug_permissions | 3 | 112/831 | 0/831 | 26/831 |
| sdk_retry | 1 | 0/1500 | 0/1500 | 1500/1500 |
| incident_responder | 0.1 | 100/1502 | 0/1502 | 227/1502 |
| region_failover | 0.05 | 55/1500 | 0/1500 | 1500/1500 |
| developer | 20 | 35/6112 | 0/6112 | 26/6112 |
| gateway_tenant | 20 | 23/5931 | 0/5931 | 5891/5931 |
| feature_rollout | 0.3 | 401/1500 | 0/1500 | 1500/1500 |
| network_move | 0.225 | 34/280 | 27/280 | 146/280 |

## Individual detectors

| Detector | Incidents with the signal | False signals/day |
| --- | --- | ---: |
| canary_tripwire | 59/600 (9.8%, 7.7%–12.5%) | 0.00 |
| novel_service_fanout | 243/600 (40.5%, 36.6%–44.5%) | 0.15 |
| error_pivot_cadence | 111/600 (18.5%, 15.6%–21.8%) | 0.75 |
| machine_cadence_session | 62/600 (10.3%, 8.1%–13.0%) | 0.37 |
| pooled_key_egress_abuse | 353/600 (58.8%, 54.9%–62.7%) | 1.24 |
| self_label_fingerprint | 149/600 (24.8%, 21.5%–28.4%) | 0.02 |
| unfamiliar_model_use | 156/600 (26.0%, 22.7%–29.7%) | 2.31 |
| sensitive_first_use | 345/600 (57.5%, 53.5%–61.4%) | 1.88 |
| shared_new_source | 37/600 (6.2%, 4.5%–8.4%) | 0.06 |

A single signal is a hunting lead. Only a registered canary or two agreeing signals page.

## Caught in time

An incident can be found after the intruder has already finished. This table counts incidents found before the intruder's last action, and incidents where the modeled response took effect before it. Before the last action is not the same as before any harm.

| Pace | Incidents | Found | Found before the last action | Contained before the last action |
| --- | ---: | ---: | ---: | ---: |
| fast | 242 | 201 | 100 | 48 |
| medium | 119 | 108 | 76 | 54 |
| slow | 239 | 209 | 207 | 205 |

## Detection and response

Time from the intruder's first action to the first page, for incidents that were found. The daily view is re-run once an hour.

| Pace | Incidents found | Median | 90th percentile |
| --- | ---: | ---: | ---: |
| machine pace | 201 | 3 min | 7 min |
| medium pace | 108 | 5 min | 9 min |
| slow pace | 209 | 40 min | 393 min |

Per sensor and per credential session:

| Sensor | Detected sessions | Median detection | P95 detection |
| --- | ---: | ---: | ---: |
| cloudtrail | 2046 | 3719.5 s | 40587.0 s |
| decoy | 59 | 0.423 s | 0.97 s |
| gateway | 711 | 554.62 s | 67675.864 s |

| Incident outcome | Incidents | Median actions before containment or censoring |
| --- | ---: | ---: |
| modeled_owner_approval | 518 | 31 |
| undetected | 82 | 65 |

An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.
