import pytest

from credwatch.containment.simulator import verify
from credwatch.graph.lineage import scenario


@pytest.mark.parametrize(
    "disabled,cutoffs",
    [
        (["primary"], {}),
        (["entry", "primary", "extra-key", "cron"], {}),
        (["proxy-a"], {}),
        (["primary", "extra-key", "cron"], {"prod_cicd": 30}),
    ],
)
def test_incomplete_plans_leave_a_witness(disabled, cutoffs):
    assert verify(scenario(), disabled, cutoffs)["remaining_witness_paths"]


def test_owner_approved_full_plan_reports_collateral_impact():
    report = verify(scenario(), ["primary", "entry", "extra-key", "cron"], {"prod_cicd": 30})
    assert report["verified"] and report["ci_jobs_interrupted"] == 2


def test_verifier_rejects_removing_the_goal_or_source():
    for node in ("external", "bucket"):
        with pytest.raises(ValueError):
            verify(scenario(), [node])
