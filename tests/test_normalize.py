from credwatch.ingest.normalize import normalize


def test_ci_role_history_and_sessions():
    def normalize_session(session):
        return normalize(
            dict(
                eventID=session,
                eventTime="2024-01-01T00:00:00Z",
                eventName="ListRoles",
                eventSource="iam.amazonaws.com",
                userIdentity=dict(
                    arn=f"arn:aws:sts::123:assumed-role/build/{session}",
                    accountId="123",
                    sessionContext={"sessionIssuer": {"arn": "arn:aws:iam::123:role/build"}},
                ),
            ),
            1704067201234,
        )

    first, second = map(normalize_session, ["one", "two"])
    assert first.role_arn == second.role_arn
    assert first.actor != second.actor
    assert first.event_time < first.ingest_time


def test_missing_identity_is_isolated():
    base = dict(eventTime="2024-01-01T00:00:00Z", eventName="ListRoles", eventSource="iam")
    assert (
        normalize(dict(base, eventID="a"), 1704067200000).actor
        != normalize(dict(base, eventID="b"), 1704067200000).actor
    )


def test_denied_resource_labels_survive_normalization():
    event = normalize(
        dict(
            eventID="denied",
            eventTime="2024-01-01T00:00:00Z",
            eventName="CreateRole",
            eventSource="iam",
            errorCode="AccessDenied",
            requestParameters={"roleName": "probe-i321"},
        ),
        1704067201000,
    )
    assert event.denied and "probe-i321" in event.subject_name
