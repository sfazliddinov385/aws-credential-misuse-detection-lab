import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from credwatch.deception.llm_client import trace


class FakeModel(BaseHTTPRequestHandler):
    """Stands in for a local model server: asks for tools on three turns, then answers."""

    turns = 0
    plan = {
        1: ["clock_status", "service_status"],
        2: ["clock_status"],
        3: ["service_status", "sample_identity"],
    }

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert {t["function"]["name"] for t in body["tools"]} == {"clock_status", "service_status"}
        type(self).turns += 1
        calls = [{"function": {"name": n, "arguments": {}}} for n in self.plan.get(self.turns, [])]
        data = json.dumps({"message": {"role": "assistant", "content": "", "tool_calls": calls}})
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data.encode())


def run(handler, **options):
    handler.turns = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        return trace("fake", f"http://127.0.0.1:{server.server_port}", **options)
    finally:
        server.shutdown()
        server.server_close()


def test_agent_loop_runs_until_the_model_stops_and_never_calls_bait():
    result = run(FakeModel, rounds=8)
    assert result["mode"] == "agent_loop" and result["model_turns"] == 4
    assert result["methods"] == [
        "tools/list",
        "tools/call/clock_status",
        "tools/call/service_status",
        "tools/call/clock_status",
        "tools/call/service_status",
    ]
    assert len(result["gaps_ms"]) == 4
    # Turn starts are tracked apart from calls made inside one turn.
    assert result["gaps_after_model_turn"] == 3 and result["gaps_inside_one_turn"] == 1


class Greedy(FakeModel):
    """Asks for twenty calls on every turn and never stops by itself."""

    plan = {n: ["clock_status", "service_status"] * 10 for n in range(1, 100)}


def test_long_runs_are_capped_per_turn_and_by_rounds():
    result = run(Greedy, rounds=7, polls=25)
    assert result["model_turns"] == 7 and result["tool_calls"] == 7 * 8
    assert result["gaps_after_model_turn"] == 7 and result["gaps_inside_one_turn"] == 49
