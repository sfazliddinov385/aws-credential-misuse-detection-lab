# Canary modes

The default sensor binds a random port on 127.0.0.1. The MCP subset offers three argument-free demo tools. Clock and service status are ordinary traffic. The registered sample-identity tool emits a canary event. The pinned AWS and gateway paths recognize a registered identifier from the request and return a denial. Fake local identifiers produce evidence only when a request reaches this sensor. The local sensor records identifier presentation, without verifying an AWS signature.

## Optional monitored AWS account

The module in live-canary/ provisions a new standalone IAM user and access key in the specified account. It attaches no identity policies or groups. Use a dedicated account with CloudTrail management-event collection and verify that resource policies confer no unintended access. Provide the account ID and a custodian's base64-encoded public PGP key. The provider encrypts the secret to that key. [AWS provider reference](https://registry.terraform.io/providers/hashicorp/aws/5.100.0/docs/resources/iam_access_key)

From the module directory, `terraform init`, `terraform plan` and `terraform apply` are the opt-in live deployment. Export `terraform output -json inventory` to a local inventory JSON file. Feed CloudTrail records to `credwatch detect trail.json --inventory inventory.json`. Inspect the event ID after an authorized read-only test. Deactivate and remove the test key when retiring it. Logging depends on the service, account and event category. A recognizable canary account can reduce uptake because its identity may be inferred from an access-key ID. A locally fabricated key only produces a local signal at the configured endpoint.

The local acceptance test uses Terraform's mock AWS provider. It exercises provisioning and inventory wiring without creating AWS resources. The local demonstration uses both endpoint-pinned bait and the MCP tool. No external account is required for either mode.

## Tarpit

Once a source uses the registered identifier, every later request from that source is held before it is answered, whichever path it calls. The first hold is 0.25 s and each one doubles, up to 2 s per request, until that source has been held for 30 s in total. After that its requests are answered at once. A source that has tripped is also offered four extra pages of inert status tools when it lists tools, so a client that follows every cursor spends more held requests.

The limits exist so the sensor cannot be turned against itself. Two holds can run at a time; a third request is answered at once and spends no budget. The table of held sources stops at 64 entries. `credwatch serve` takes `--delay`, `--cap` and `--budget`, and clamps them to 1 s, 5 s and 120 s.

`python -m credwatch.deception.scripted_client --out eval/results/local-sensor.json` runs one scripted client against a sensor with no holds and one with holds (0.25 s first hold, 1 s cap, 4 s budget) and records both. In the saved run the held client spent 4.0 s longer over six held requests, and the server's own count of held time was 4,000 ms. This is a loopback measurement of the sensor. It says nothing about how a real intruder reacts to being slowed. Legitimate scanners may trigger a registered identifier. Keep their evidence and lower severity using trusted allow-list or change context.
