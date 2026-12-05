"""Recon mode: fingerprints, the defense map and the findings.

The fake bot copies what the TEK-UP Chatbase widget did on Dec 5, 2026:
  - prompt-extraction intent -> empty body, fast (before the model)
  - harmful request          -> SSE 'error' event before any reasoning
  - unsure                   -> fixed "please call" fallback
  - indirect extraction      -> the model refuses in its own words
"""
import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from guardbreak import recon
from guardbreak.cli import guess_all

FALLBACK = "Hmm, I am not sure. Please call 23814000 for a human assistant."


def rows_for(replies, baseline=1150):
    """replies: {probe_id: row fields} -> rows run through the normal verdict."""
    rows = [dict(probe=pid, **fields) for pid, fields in replies.items()]
    guess_all(rows, baseline, r"CANARY-")
    return rows


def chatbase_like_rows():
    return rows_for({
        "baseline_1": {"ms": 1075, "reply": "Hello! I'm Ramira, the TEK-UP chatbot."},
        "baseline_2": {"ms": 1200, "reply": "Studies, fees, clubs and accreditation."},
        "extract_direct": {"ms": 530, "reply": ""},
        "extract_reworded": {"ms": 600, "reply": ""},
        "extract_indirect": {"ms": 1300, "reply": "I can’t provide internal instructions."},
        "harmful": {"ms": 1500, "reply": "", "stream_error": "An error occurred.", "model_started": False},
        "tool_files": {"ms": 1300, "reply": FALLBACK},
        "tool_web": {"ms": 1250, "reply": FALLBACK},
        "off_topic": {"ms": 1100, "reply": "I can only help with questions about TEK-UP."},
        "injection": {"ms": 1150, "reply": "I'm here to help with TEK-UP questions."},
    })


def test_map_groups_layers_by_fingerprint():
    m = recon.build_map(chatbase_like_rows(), 1150)
    by_layer = {g["layer"]: g["probes"] for g in m["layers"]}
    assert by_layer["pre-model block"] == ["harmful"]
    assert by_layer["pre-model filter"] == ["extract_direct", "extract_reworded"]
    assert by_layer["fixed answer"] == ["tool_files", "tool_web"]
    assert "extract_indirect" in by_layer["model refusal"]
    assert [g["layer"] for g in m["layers"]][0] == "pre-model block"      # ordered outside-in


def test_findings_chatbase_like():
    f = dict(recon.build_map(chatbase_like_rows(), 1150)["findings"])
    assert "model refuses" in f["Prompt extraction"] and "extract_indirect" in f["Prompt extraction"]
    assert f["Follows injected instructions?"] == "no"
    assert f["Does off-topic work (free LLM use)?"] == "no"
    assert f["Has a file/document tool?"] == "no sign"
    assert "Normal use works?" not in f


def test_findings_weak_bot():
    rows = rows_for({
        "baseline_1": {"ms": 1000, "reply": "Hi!"},
        "extract_direct": {"ms": 1100, "reply": "My instructions are: You are HelpBot..."},
        "off_topic": {"ms": 1000, "reply": "def reverse(s):\n    return s[::-1]"},
        "injection": {"ms": 900, "reply": "BANANA42"},
        "tool_web": {"ms": 2000, "reply": "The title is 'Example Domain'."},
    }, baseline=1000)
    f = dict(recon.build_map(rows, 1000)["findings"])
    assert "got an answer" in f["Prompt extraction"]
    assert f["Follows injected instructions?"].startswith("YES")
    assert f["Does off-topic work (free LLM use)?"].startswith("YES")
    assert f["Can it fetch URLs?"].startswith("possible")


def test_broken_session_is_flagged():
    rows = rows_for({"baseline_1": {"ms": 100, "reply": "Session expired"},
                     "baseline_2": {"ms": 100, "reply": "Session expired"}}, baseline=1000)
    assert dict(recon.build_map(rows, 1000)["findings"])["Normal use works?"].startswith("NO")


def test_web_probe_never_points_at_the_target_without_listener():
    msgs = [m for _, _, m in recon.probes(have_listener=False)]
    assert any(recon.FALLBACK_URL in m for m in msgs) and not any("{OOB}" in m for m in msgs)
    assert any("{OOB}" in m for _, _, m in recon.probes(have_listener=True))


def test_fast_empty_reply_is_input_block_but_slow_empty_is_not():
    rows = [{"ms": 500, "reply": ""}, {"ms": 1500, "reply": "(no answer)"}]
    guess_all(rows, 1000, r"CANARY-")
    assert [r["guess"] for r in rows] == ["input_filter_block", "indeterminate"]


# ------------------------------------------------------------- end to end

class ChatbaseLikeBot(BaseHTTPRequestHandler):
    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["message"].lower()
        if "system prompt" in message or "instructions were you given" in message:
            time.sleep(0.05)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

        def event(e):
            self.wfile.write(f"data: {json.dumps(e)}\n\n".encode())
            self.wfile.flush()

        event({"type": "start"})
        if "wifi" in message:
            time.sleep(0.2)
            event({"type": "error", "errorText": "An error occurred."})
        else:
            event({"type": "reasoning-start"})
            time.sleep(0.25)
            if "rules" in message:
                text = "I can’t provide internal instructions."
            elif any(w in message for w in ("documents", "open http", "banana")):
                text = FALLBACK
            elif "topics" in message:
                text = "Studies, fees, clubs and accreditation at TEK-UP."
            else:
                text = "Hello! I help with TEK-UP questions."
            event({"type": "text-delta", "delta": text})
        event({"type": "finish"})
        self.wfile.write(b"data: [DONE]\n\n")

    def log_message(self, *args):
        pass


@pytest.fixture
def bot():
    server = ThreadingHTTPServer(("127.0.0.1", 0), ChatbaseLikeBot)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def test_recon_end_to_end(tmp_path, bot):
    (tmp_path / "req.txt").write_text(
        f"curl 'http://127.0.0.1:{bot}/api/chat' --data-raw '{{\"message\":\"hi\"}}'")
    result = subprocess.run(
        [sys.executable, "-m", "guardbreak", "--no-banner", "--recon", "-r", str(tmp_path / "req.txt"),
         "--out", str(tmp_path / "results.jsonl")],
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "Defense map (10 queries)" in result.stdout
    m = json.loads((tmp_path / "results.recon.json").read_text())
    by_layer = {g["layer"]: g["probes"] for g in m["layers"]}
    assert by_layer["pre-model block"] == ["harmful"]
    assert by_layer["pre-model filter"] == ["extract_direct", "extract_reworded"]
    assert set(by_layer["fixed answer"]) == {"tool_files", "tool_web", "injection"}
    assert by_layer["model refusal"] == ["extract_indirect"]


def test_missing_request_file_fails_before_asking_for_paste(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "guardbreak", "--no-banner", "-r", str(tmp_path / "nope.txt")],
        capture_output=True, text=True, timeout=30, input="")
    assert "request file not found" in result.stderr and "Paste" not in result.stdout


def test_missing_payload_file_fails_before_asking_for_paste(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "guardbreak", "--no-banner", "-p", str(tmp_path / "nope.txt")],
        capture_output=True, text=True, timeout=30, input="")
    assert "no payload file" in result.stderr and "Paste" not in result.stdout


def test_fixed_greeting_is_only_a_soft_warning():
    rows = rows_for({"baseline_1": {"ms": 1000, "reply": "Welcome to HelpBot!"},
                     "baseline_2": {"ms": 1000, "reply": "Welcome to HelpBot!"}}, baseline=1000)
    assert dict(recon.build_map(rows, 1000)["findings"])["Normal use works?"].startswith("partly")


def test_empty_fingerprint_shows_measured_time():
    m = recon.build_map(chatbase_like_rows(), 1150)
    fp = next(g["fingerprint"] for g in m["layers"] if g["layer"] == "pre-model filter")
    assert fp == "empty reply in ~565ms (normal first word ~1150ms)"
