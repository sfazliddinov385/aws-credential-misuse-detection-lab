"""Apply historical role context before detection and deduplicate delivered events."""

import csv
import json
from collections import defaultdict
from datetime import datetime

from canarypulse import ROOT

from .normalize import normalize

DAY = 86400000


class History:
    """Role history. A value is familiar after `min_days` distinct days inside the window.

    One busy day cannot make an operation familiar, which limits how much a single
    undetected session can teach the baseline.
    """

    PACED_GAP_MS = 2000
    PACED_EVENTS = 20

    def __init__(self, min_days=2):
        self.first = {}
        self.last = defaultdict(dict)
        self.min_days = min_days
        self.previous = {}
        self.fast = defaultdict(int)

    def mark(self, role, key, day):
        days = self.last[role].setdefault(key, [])
        if day not in days:
            days.append(day)
            days.sort()
            del days[: -self.min_days]

    def observe(self, event):
        role = event.role_arn
        self.first[role] = min(self.first.get(role, event.event_time), event.event_time)
        for key in (
            ("api", event.service, event.api),
            ("network", event.network),
            ("model", event.model_id),
        ):
            self.mark(role, key, event.event_time // DAY)
        # A role is machine-paced once it has produced many rapid calls on a day. Automation
        # roles earn this quickly, and the cadence signal then stops counting for them.
        before = self.previous.get(event.actor)
        self.previous[event.actor] = event.event_time
        if before is not None and 0 <= event.event_time - before <= self.PACED_GAP_MS:
            day = event.event_time // DAY
            self.fast[role, day] += 1
            if self.fast[role, day] == self.PACED_EVENTS:
                self.mark(role, ("paced",), day)

    def enrich(self, event, as_of):
        role = event.role_arn
        event.warm = int(role in self.first and as_of - self.first[role] >= 7 * DAY)
        seen = self.last.get(role, {})

        def unseen(key):
            recent = [d for d in seen.get(key, ()) if d * DAY >= as_of - 30 * DAY]
            return len(recent) < self.min_days

        event.novel = int(event.warm and unseen(("api", event.service, event.api)))
        event.new_network = int(
            bool(event.warm and event.network and unseen(("network", event.network)))
        )
        event.paced_role = int(event.warm and not unseen(("paced",)))
        event.new_model = int(
            bool(event.warm and event.model_id and unseen(("model", event.model_id)))
        )
        return event

    def export(self, as_of):
        """The same history as two small tables, for a SIEM that looks values up by role.

        `roles` says whether a role has a week of history and whether it is machine-paced.
        `history` lists every operation and network a role used on enough recent days.
        """
        roles, familiar = [], []
        for role, first in sorted(self.first.items()):
            seen = self.last.get(role, {})

            def known(key):
                recent = [d for d in seen.get(key, ()) if d * DAY >= as_of - 30 * DAY]
                return len(recent) >= self.min_days

            roles.append(
                {
                    "role_arn": role,
                    "warm": int(as_of - first >= 7 * DAY),
                    "paced_role": int(known(("paced",))),
                }
            )
            for key in sorted(seen, key=str):
                if key[0] in ("api", "network") and key[-1] and known(key):
                    familiar.append({"role_arn": role, "history_key": "|".join(key), "familiar": 1})
        return roles, familiar


LOOKUPS = {
    "canarypulse_roles.csv": ["role_arn", "warm", "paced_role"],
    "canarypulse_history.csv": ["role_arn", "history_key", "familiar"],
    "canarypulse_inventory.csv": ["kind", "value", "flag"],
}


def allowed(inventory):
    """Roles and user agents the owner registered as planned change."""
    listed = json.loads((ROOT / "detections/allowlist.json").read_text())
    extra = inventory.get("allowlist", {})
    roles = listed["role_arns"] + extra.get("role_arns", []) + inventory.get("change_roles", [])
    return set(roles), set(listed["user_agents"] + extra.get("user_agents", []))


def review(events, history=(), inventory=None, places=None):
    """Add role history and the owner's inventory to imported events. Returns the History."""
    hist = History()
    if places:
        places.apply(events)
        places.apply(history)
    if history and events:
        cutoff = min(e.event_time for e in events)
        for e in history:
            if e.ingest_time < cutoff:
                hist.observe(e)
        for e in events:
            hist.enrich(e, cutoff)
    roles, agents = allowed(inventory or {})
    for e in events:
        if e.role_arn in roles or e.user_agent in agents:
            e.change_window = 1
    return hist


def write_lookups(folder, hist, as_of, inventory=None):
    """Write the three lookup files the raw CloudTrail searches read."""
    inventory = inventory or {}
    roles, familiar = hist.export(as_of)
    change_roles, agents = allowed(inventory)
    listed = [
        *(("canary_key", v) for v in inventory.get("canary_ids", [])),
        *(("canary_arn", v) for v in inventory.get("canary_arns", [])),
        *(("change_role", v) for v in sorted(change_roles)),
        *(("change_agent", v) for v in sorted(agents)),
    ]
    tables = {
        "canarypulse_roles.csv": roles,
        "canarypulse_history.csv": familiar,
        "canarypulse_inventory.csv": [{"kind": k, "value": v, "flag": 1} for k, v in listed],
    }
    folder.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        with (folder / name).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, LOOKUPS[name], lineterminator="\n")
            writer.writeheader()
            # A header-only lookup file is an error in some SIEM versions.
            writer.writerow(dict.fromkeys(LOOKUPS[name], "-"))
            writer.writerows(rows)
    return sorted(tables)


def raw_records(path):
    text = path.read_text(encoding="utf-8-sig")
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        yield from (json.loads(line) for line in text.splitlines() if line.strip())
    else:
        yield from (obj if isinstance(obj, list) else obj.get("Records", [obj]))


def import_trace(path, registered=(), as_of=None, registered_arns=()):
    events = []
    seen = set()
    for raw in raw_records(path):
        key = raw["eventID"]
        if key in seen:
            continue
        seen.add(key)
        ts = int(datetime.fromisoformat(raw["eventTime"].replace("Z", "+00:00")).timestamp() * 1000)
        event = normalize(raw, ts if as_of is None else max(as_of, ts))
        identity = raw.get("userIdentity") or {}
        event.canary = int(
            identity.get("accessKeyId") in registered or identity.get("arn") in registered_arns
        )
        events.append(event)
    return events
