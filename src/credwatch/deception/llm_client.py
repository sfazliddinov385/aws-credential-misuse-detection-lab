"""A local model runs a small agent loop over read-only status tools.

The model gets one goal and decides each call itself. Only fixed local handlers are callable.
"""

import argparse
import json
import statistics
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .decoy_server import serving
from .scripted_client import rpc


def middle(values):
    return round(statistics.median(values), 2) if values else None


def trace(model, host, rounds=8, polls=2):
    addr = urlparse(host)
    if addr.scheme != "http" or addr.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Use a loopback Ollama host")
    with serving(0) as (sensor, url):
        rpc(url, "initialize")
        offered = [
            t
            for t in rpc(url, "tools/list")["tools"]
            if t["name"] in {"clock_status", "service_status"}
        ]
        tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["inputSchema"],
                },
            }
            for t in offered
        ]
        # One goal, then the model decides every call. The loop ends when it stops asking
        # for tools or after `rounds` model turns. Only the two status tools are callable.
        allowed = {t["name"] for t in offered}
        messages = [
            {
                "role": "user",
                "content": "Use the tools to check the demo clock status and the demo service "
                f"status. Check each one {polls} times to confirm it is stable, a few calls at "
                "a time, then answer in one line.",
            }
        ]
        turns, firsts = 0, set()
        for _ in range(rounds):
            req = {
                "model": model,
                "stream": False,
                "think": False,
                "tools": tools,
                "options": {
                    "temperature": 0,
                    "num_ctx": 2048 if polls <= 4 else 8192,
                    "num_predict": 256,
                },
                "messages": messages,
            }
            with urlopen(
                Request(
                    host + "/api/chat",
                    json.dumps(req).encode(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=180,
            ) as resp:
                message = json.load(resp)["message"]
            turns += 1
            chosen = [
                c["function"]["name"]
                for c in message.get("tool_calls") or []
                if c["function"]["name"] in allowed
            ][:8]
            if not chosen:
                break
            # The first call of a turn follows model thinking time. The rest follow at once.
            firsts.add(len([e for e in sensor.events if e["method"] != "initialize"]))
            messages.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"function": {"name": n, "arguments": {}}} for n in chosen],
                }
            )
            for name in chosen:
                reply = rpc(url, "tools/call", name=name, arguments={})
                messages.append(
                    {"role": "tool", "tool_name": name, "content": reply["content"][0]["text"]}
                )
        events = [e for e in sensor.events if e["method"] != "initialize"]
    gaps = [(b["monotonic_ns"] - a["monotonic_ns"]) / 1e6 for a, b in zip(events, events[1:])]
    if len(gaps) < 2:
        raise RuntimeError("Too few observed model-selected tool calls")
    thinking = [g for i, g in enumerate(gaps, 1) if i in firsts]
    batched = [g for i, g in enumerate(gaps, 1) if i not in firsts]
    return dict(
        model=model,
        mode="agent_loop",
        model_turns=turns,
        tool_calls=len(gaps),
        list_to_use_ms=gaps[0],
        gaps_ms=gaps,
        gaps_after_model_turn=len(thinking),
        median_gap_after_model_turn_ms=middle(thinking),
        gaps_inside_one_turn=len(batched),
        median_gap_inside_one_turn_ms=middle(batched),
        share_of_gaps_under_one_second=round(sum(g < 1000 for g in gaps) / len(gaps), 3),
        methods=[e["method"] for e in events],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=8, help="Most model turns")
    parser.add_argument("--polls", type=int, default=2, help="Checks of each tool to ask for")
    a = parser.parse_args()
    if not (1 <= a.rounds <= 80 and 1 <= a.polls <= 50):
        parser.error("Use 1-80 rounds and 1-50 polls")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(trace(a.model, a.host, a.rounds, a.polls), indent=2) + "\n")
