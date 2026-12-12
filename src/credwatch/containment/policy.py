import json
from functools import lru_cache

from jsonschema import Draft7Validator

from credwatch import ROOT


@lru_cache
def configuration():
    folder = ROOT / "policies"
    return (
        json.loads((folder / "rules.json").read_text()),
        Draft7Validator(json.loads((folder / "input.schema.json").read_text())),
    )


def rule_id(item, validator):
    if not validator.is_valid(item) or item["incident_start"] > item["incident_end"]:
        return "invalid"
    if item["subject"] == "canary":
        return "canary"
    if item["tier"] in ("prod_cicd", "break_glass"):
        return "protected"
    if item["tier"] == "unknown":
        return "unknown"
    if (
        item["subject"] == "artifact"
        and item["evidence"]
        and item["incident_actor"]
        and (
            item["artifact_creator"] == item["incident_actor"]
            and item["incident_start"] <= item["created_at"] <= item["incident_end"]
        )
    ):
        return "artifact"
    if (
        item["subject"] == "user_key"
        and item["preapproved"]
        and item["evidence"]
        and (item["approved_by"].strip() and 0 < item["approved_at"] <= item["incident_start"])
    ):
        return "preapproved"
    return "review"


def decide(item):
    rules, validator = configuration()
    key = rule_id(item, validator)
    return dict(decision=rules[key]["decision"], rule_ids=[key], reasons=[rules[key]["reason"]])


def example(**overrides):
    return dict(
        {
            "subject": "canary",
            "tier": "standard",
            "registered": True,
            "preapproved": False,
            "approved_by": "",
            "approved_at": 0,
            "artifact_creator": "",
            "incident_actor": "session-a",
            "created_at": 0,
            "incident_start": 10,
            "incident_end": 30,
            "evidence": ["event-a"],
        },
        **overrides,
    )
