# Claims and evidence

| Claim or planned measurement | Evidence and scope |
| --- | --- |
| Motivation | [AWS MadPot](https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence) observed 94 actions in 12.7 minutes and described autonomous operation with moderate confidence. The 107-minute figure concerns first contact with a newly deployed sensor. |
| Trail delivery | [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html) gives an average around five minutes to S3, without a delivery guarantee. |
| Session revocation | [AWS IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) documents a cutoff that also affects legitimate older sessions of the same role. |
| Endpoint-pinned canary | [AWS SDK endpoint settings](https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html) describe endpoint selection. Only the endpoint that receives a request observes the local token. |
| Splunk startup | [Official image](https://github.com/splunk/docker-splunk) documents both license acceptance flags. Parity requires executed searches and nonempty expected witnesses. |
| Naive alert rate | Run the SQL rate rule on the seeded benign workload and count alarmed sessions per observation day. |
| Detection quality and timing | Compare held-out sessions, a naive comparator and named hard benign cases. Report sample sizes, missed sessions and source of timestamps. |
| External validity | Run the same detectors on published telemetry and report event and field coverage. External unlabeled records cannot establish recall. |
| Containment | Test explicit policy invariants and evaluate remaining paths in the declared graph. Actual enforcement and production impact require separate measurements. |

Background from the design includes the [CISA advisory copy](https://www.aha.org/system/files/media/file/2026/12/isa-advisory-defending-against-malicious-us-of-agentic-ai-frameworks-11-30-2026.pdf) and [CSA deception research](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/). The published uptake and tarpit observations describe individual studies. They are not CredWatch performance results.


## Source audit, 4 December 2026

| Reported observation | Use in CredWatch |
| --- | --- |
| The MadPot report describes about a quarter of actions less than half a second apart and pauses of 30–68 s. The fastest first contact with a newly deployed sensor was 87 s. | Only the published aggregate timing is represented in the synthetic family. No event-by-event MadPot trace is available here. [AWS, 3 December 2026](https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence) |
| CISA describes fast bursts, egress monitoring and preauthorized response in its advisory on agentic offensive frameworks. | Motivates testing signals and documenting owner authorization. [CISA advisory, 30 November 2026, AHA mirror](https://www.aha.org/system/files/media/file/2026/12/isa-advisory-defending-against-malicious-us-of-agentic-ai-frameworks-11-30-2026.pdf) |
| AWS reports credential pooling in observed ARTEX campaigns. | Motivates the gateway network feature. [AWS Security Blog](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) |
| CSA describes planted credentials, partial uptake and adaptation to deception. | The benchmark retains incident families with no canary touch. Only measured loopback delay is attributed to the tarpit. [CSA report](https://cloudsecurityalliance.org/artifacts/aof) · [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/) |
| Version-specific OPA behavior | Policy validation pins [OPA 1.23.0](https://github.com/open-policy-agent/opa/releases/tag/v1.23.0). |
