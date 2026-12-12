# CredWatch case packet

Observations: 10  |  Correlated alerts: 1

## registered-local-client

Role: local-decoy
Severity: high
Signals: canary_tripwire

Evidence IDs

- 0725121edc6c440b9d3bdce2d9d686cc
- 0d81c18e70714350ae2018fed53b1e12
- 43598cbaba3d474d9ecad97c9054de61
- 5504c59dd572467eaac1859bcf74b201
- 59a4ade579ea4b33b633f59787a7b668
- 79ca4e8530df415b95b916bf96978956
- 8fcd6fc4da8b4841adaa706e463acc38
- 91cb469faa1a4b1386228592c683ec16
- b056d5b8415446169c7b81b42764d904
- f3254d71f404486a957d47647c86e425

## Response proposal

Decision: auto_allow
- deactivate the registered decoy
- block the source at the local decoy
- apply bounded delay at the local sensor

Entry closure: retire the registered identifier
