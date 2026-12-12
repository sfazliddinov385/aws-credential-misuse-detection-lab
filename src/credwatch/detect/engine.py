import json
import tempfile
from pathlib import Path

import duckdb
import yaml

from credwatch import ROOT
from credwatch.ingest.models import Event


def config():
    return yaml.safe_load((ROOT / "detections/thresholds.yml").read_text())


def detector_names():
    return sorted(path.parent.name for path in (ROOT / "detections").glob("*/detection.sql"))


SESSION_SPLIT = {
    "sql": (
        "    sum(CASE WHEN previous_time IS NULL OR event_time-previous_time > {idle_ms} THEN 1 ELSE 0 END)\n"
        "      OVER (PARTITION BY actor,role_arn ORDER BY event_time,event_id ROWS UNBOUNDED PRECEDING) AS sid\n",
        "    event_time // {day_ms} AS sid\n",
    ),
    "spl": (
        "| streamstats sum(begin) AS sid by actor role_arn\n",
        "| eval sid=floor(event_time/{day_ms})\n",
    ),
}


def day_view(text, extension):
    """The same logic grouped by credential and calendar day (UTC) in place of idle-gap sessions."""
    old, new = SESSION_SPLIT[extension]
    if old not in text:
        raise ValueError(f"sessions.{extension} changed; update SESSION_SPLIT")
    return text.replace(old, new)


def expand(detector, extension, source="normalized"):
    """Runnable query text. source="cloudtrail" prefixes the SPL that reads raw CloudTrail."""
    root = ROOT / "detections"
    query = (root / detector / f"detection.{extension}").read_text()
    common = (root / f"sessions.{extension}").read_text()
    query = query.replace("@sessions:day@", day_view(common, extension))
    values = config()
    if source == "cloudtrail":
        from credwatch.ingest.normalize import SENSITIVE, WRITE_PREFIXES

        query = (root / "cloudtrail.spl").read_text() + query
        values = {
            **values,
            "write_prefixes": "|".join(WRITE_PREFIXES),
            "sensitive_list": ",".join(f'"{name}"' for name in sorted(SENSITIVE)),
        }
    return query.replace("@sessions@", common).format_map(values)


def cases(detector):
    data = json.loads((ROOT / "detections" / detector / "fixtures/cases.json").read_text())
    events, expected = [], set()
    for case in data:
        actor = case["actor"]
        if case["positive"]:
            expected.add(actor)
        for index, overrides in enumerate(case["events"]):
            ts = 1704067200000 + 1000 * index
            item = dict(
                event_id=f"{actor}-{index:03}",
                actor=actor,
                role_arn="role/fixture",
                event_time=ts,
                ingest_time=ts + 600000,
                service="sts",
                api="GetCallerIdentity",
            )
            item.update(overrides)
            events.append(Event(**item))
    return events, expected


def store_events(db, events):
    columns = Event.model_fields.keys()
    numeric = {name for name, field in Event.model_fields.items() if field.annotation is int}
    db.execute(
        "create or replace table events ("
        + ", ".join(f"{key} {'bigint' if key in numeric else 'varchar'}" for key in columns)
        + ")"
    )
    if events:
        types = ", ".join(f"'{k}':'{'BIGINT' if k in numeric else 'VARCHAR'}'" for k in columns)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.ndjson"
            with path.open("w", encoding="utf-8", newline="\n") as stream:
                stream.writelines(e.model_dump_json() + "\n" for e in events)
            db.execute(
                "INSERT INTO events SELECT * FROM read_json(?, format='newline_delimited', "
                "columns={" + types + "})",
                [str(path)],
            )


def query_rows(db, detector):
    return sorted(
        (str(actor), str(evidence))
        for actor, evidence in db.execute(expand(detector, "sql")).fetchall()
    )


def sql_fixture(detector):
    rows, expected = cases(detector)
    with duckdb.connect() as db:
        store_events(db, rows)
        result = query_rows(db, detector)
    assert {actor for actor, _ in result} == expected, (detector, result, expected)
    return result
