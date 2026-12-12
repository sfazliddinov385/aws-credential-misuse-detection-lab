from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from credwatch.cli import demo


@pytest.mark.parametrize("case", ["canary", "ci", "developer", "gateway"])
def test_demo_case_has_retrievable_evidence_and_dry_run(case):
    with TemporaryDirectory() as tmp:
        case_dir = Path(tmp) / case
        result = demo(case, case_dir)
        assert result["alerts"] and result["alerts"][0]["evidence_ids"]
        assert all(
            key in result["evidence"] for alert in result["alerts"] for key in alert["evidence_ids"]
        )
        assert result["plan"]["dry_run"]
        assert (case_dir / "case.json").is_file()
        assert (case_dir / "case.md").is_file()
        if case == "canary":
            # A touched canary is high severity even though the decoy role has no history.
            assert result["alerts"][0]["severity"] == "high"
            assert result["timing"]["requests_held"] >= 5
        if case == "ci":
            assert result["plan"]["decision"] == "block"
            assert result["hypothetical_owner_approved_impact"]["ci_jobs_interrupted"] == 2
