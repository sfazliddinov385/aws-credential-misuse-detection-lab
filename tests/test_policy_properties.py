import pytest
from hypothesis import given
from hypothesis import strategies as st

from credwatch.containment.policy import decide, example


@pytest.mark.parametrize("tier", ["prod_cicd", "break_glass"])
@given(subject=st.sampled_from(["user_key", "artifact", "canary", "role"]), pre=st.booleans())
def test_protected_overrides_flags(tier, subject, pre):
    assert decide(example(tier=tier, subject=subject, preapproved=pre))["decision"] == "block"


@given(field=st.sampled_from(sorted(example())))
def test_missing_field_blocks(field):
    item = example()
    del item[field]
    assert decide(item)["decision"] == "block"


@given(extra=st.text(min_size=1).filter(lambda s: s not in example()))
def test_unrecognized_fields_block(extra):
    assert decide({**example(), extra: True})["decision"] == "block"


@given(
    tier=st.sampled_from(["standard", "unknown", "prod_cicd", "break_glass"]),
    subject=st.sampled_from(["user_key", "artifact", "role", "canary"]),
    when=st.integers(0, 100),
)
def test_losing_evidence_never_authorizes(tier, subject, when):
    item = example(tier=tier, subject=subject, created_at=when, artifact_creator="session-a")
    before = decide(item)["decision"]
    after = decide({**item, "evidence": []})["decision"]
    assert before == "auto_allow" or after != "auto_allow"


@given(pre=st.booleans(), n=st.integers(min_value=0, max_value=100))
def test_registered_valid_standard_canary(pre, n):
    assert decide(example(preapproved=pre, created_at=n))["decision"] == "auto_allow"


@given(st.data())
def test_every_valid_canary_subject_is_auto_allowed(data):
    values = {
        "evidence": data.draw(st.lists(st.text(min_size=1), unique=True, max_size=5)),
        "approved_by": data.draw(st.text()),
        "approved_at": data.draw(st.integers(0, 10**9)),
        "artifact_creator": data.draw(st.text()),
        "incident_actor": data.draw(st.text()),
        "created_at": data.draw(st.integers(0, 10**9)),
        "preapproved": data.draw(st.booleans()),
        "incident_start": data.draw(st.integers(0, 10**9)),
    }
    values["incident_end"] = data.draw(st.integers(values["incident_start"], 10**10))
    assert decide(example(**values))["rule_ids"] == ["canary"]


@pytest.mark.parametrize(
    "override",
    [{"registered": False}, {"tier": "prod_cicd"}, {"tier": "break_glass"}, {"tier": "unknown"}],
)
def test_conflicting_canary_tags_are_malformed(override):
    assert decide(example(**override))["rule_ids"] == ["invalid"]
