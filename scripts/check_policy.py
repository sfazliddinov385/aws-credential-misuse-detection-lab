"""Validate the policy in the actual OPA engine, including Python parity witnesses."""

import argparse
import json
import shutil
import subprocess
import tempfile
from itertools import product
from pathlib import Path

from credwatch import ROOT
from credwatch.containment.policy import decide, example


def run(opa, regal):
    folder = ROOT / "policies"
    files = sorted(folder.glob("*.rego"))
    subprocess.run(
        [opa, "fmt", "--fail", *[str(p) for p in files]], stdout=subprocess.DEVNULL, check=True
    )
    subprocess.run([regal, "lint", *[str(p) for p in files]], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp)
        for p in files:
            shutil.copy(p, bundle / p.name)
        cfg = {
            k: json.loads((folder / f).read_text())
            for k, f in [("rules", "rules.json"), ("schema", "input.schema.json")]
        }
        (bundle / "data.json").write_text(json.dumps({"config": cfg}))
        subprocess.run([opa, "check", "--strict", str(bundle)], check=True)
        subprocess.run([opa, "test", str(bundle)], check=True)
        cmd = [opa, "test", "--coverage", "--format=json", str(bundle)]
        coverage = json.loads(subprocess.check_output(cmd))
        fixtures = [
            example(
                subject=s,
                tier=t,
                registered=r,
                preapproved=True,
                approved_by="owner",
                approved_at=5,
                artifact_creator="session-a",
                created_at=20,
            )
            for s, t, r in product(
                ["canary", "artifact", "user_key", "role"],
                ["standard", "unknown", "prod_cicd", "break_glass"],
                [True, False],
            )
        ]
        fixtures.extend([{}, example(evidence=[]), {**example(), "unexpected": 1}])
        query = "[result | some item in input; result := data.policies.result with input as item]"
        command = [opa, "eval", "--stdin-input", "--data", str(bundle), "--format=json", query]
        output = json.loads(subprocess.check_output(command, input=json.dumps(fixtures), text=True))
        actual = output["result"][0]["expressions"][0]["value"]
        assert actual == [decide(item) for item in fixtures]
        return {"opa_coverage_pct": coverage["coverage"], "cross_checks": len(fixtures)}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--opa", default="opa")
    p.add_argument("--regal", default="regal")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    report = run(a.opa, a.regal)
    print(report)
    if a.out:
        a.out.write_text(json.dumps(report, indent=2) + "\n")
