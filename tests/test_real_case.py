import json

from credwatch import ROOT
from eval.datasets.cyberstrike_replay import run, timeline


def test_replay_follows_the_published_counts():
    steps = timeline()
    calls = sum(repeat for *_, repeat, _ in steps)
    assert calls == 78  # the report counts 78 alerts over four active days
    assert sorted({day for day, *_ in steps}) == [0, 1, 2, 16]
    identities = sum(repeat for _, _, _, _, call, repeat, _ in steps if call == "GetCallerIdentity")
    assert identities == 11
    assert sum(r for _, _, _, _, call, r, _ in steps if call == "DescribeInstanceAttribute") == 58


def test_saved_result_is_what_the_rules_do_today():
    """The miss on this case is recorded. A change to the rules must update the record."""
    saved = json.loads((ROOT / "eval/results/real-case-cyberstrikeai.json").read_text())
    assert run() == saved
    for days in saved["readings"].values():
        assert all(day["pages_on_normal_work"] == [] for day in days)
