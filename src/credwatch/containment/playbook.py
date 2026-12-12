from .policy import decide


def plan(item, entry_vector):
    decision = decide(item)
    options = {
        "canary": [
            "deactivate the registered decoy",
            "block the source at the local decoy",
            "apply bounded delay at the local sensor",
        ],
        "artifact": ["remove only the artifact identified by verified lineage"],
        "preapproved": [
            "disable the named key",
            "inventory derived sessions and deny older tokens in scope",
        ],
        "unknown": ["draft a scoped deny", "page security on call"],
        "protected": ["page the owner", "request approval for session revocation"],
        "review": ["request owner approval"],
        "invalid": ["record the validation failure"],
    }
    closures = {
        "ci_trust": "review and narrow the OIDC trust relationship",
        "leaked_file": "remove the exposed file and rotate the credential",
        "developer_key": "rotate the affected secret and check dependent sessions",
        "gateway": "rotate the affected gateway token",
        "decoy": "retire the registered identifier",
    }
    if decision["rule_ids"] == ["protected"]:
        options["protected"] = (
            ["page a human; preserve break-glass access"]
            if item["tier"] == "break_glass"
            else [
                "preserve the shared CI role",
                "review separately proven incident artifacts",
                "request owner approval for session revocation",
            ]
        )
    return {
        **decision,
        "dry_run": True,
        "actions": options[decision["rule_ids"][0]],
        "entry_vector": entry_vector,
        "close_entry": closures.get(entry_vector, "establish the entry vector"),
        "authorization_scope": "subject only; entry changes and shared-role changes require their own decisions",
    }
