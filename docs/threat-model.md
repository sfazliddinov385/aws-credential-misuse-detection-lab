# Threat model

CredWatch evaluates alerts for possible cloud credential misuse in recorded telemetry. The subject may already hold a developer credential, a CI session or a gateway token. A local decoy can also report a registered tripwire being used. A detector identifies behavior; operator identity and autonomy require independent evidence.

The trust boundary is the normalized event store, read-only inventory, baseline and canary registry. Input labels used to score a benchmark must never enter a query. IPs can change inside one session. A role's history spans credential sessions, while evidence for an individual alert stays scoped to its credential. Missing identity cannot justify joining unrelated callers.

Model containment as a proposal with explicit impact, credential age cutoffs and remaining paths. Protected identities and invalid inputs take precedence over a canary flag. Production IAM changes, shell execution by a model, and contacting live targets are outside the benchmark.
