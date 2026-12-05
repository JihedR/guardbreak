"""Streamed (SSE) replies: text extraction, errors, and the verdicts built on them.

The Vercel AI SDK samples have the same shape as a real Chatbase widget reply
(encrypted reasoning blobs shortened).
"""
import json

from guardbreak import stream
from guardbreak.cli import guess_all, new_conversation


def sse(*events):
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


ANSWER = sse(
    {"type": "start", "messageId": "m1"},
    {"type": "start-step"},
    {"type": "reasoning-start", "id": "rs_1", "providerMetadata": {"openai": {"reasoningEncryptedContent": "gAAA..."}}},
    {"type": "reasoning-end", "id": "rs_1"},
    {"type": "text-start", "id": "msg_1"},
    {"type": "text-delta", "id": "msg_1", "delta": "Hello! "},
    {"type": "text-delta", "id": "msg_1", "delta": "I’m Ramira."},
    {"type": "text-end", "id": "msg_1"},
    {"type": "finish", "finishReason": "stop"},
)

BLOCKED_BEFORE_MODEL = sse(
    {"type": "start", "messageId": "m2"},
    {"type": "start-step"},
    {"type": "error", "errorText": "An error occurred."},
    {"type": "finish-step"},
    {"type": "finish", "finishReason": "unknown"},
)

CUT_AFTER_REASONING = sse(
    {"type": "start-step"},
    {"type": "reasoning-start", "id": "rs_2"},
    {"type": "reasoning-end", "id": "rs_2"},
    {"type": "error", "errorText": "An error occurred."},
)


def test_vercel_answer():
    p = stream.parse(ANSWER)
    assert p == {"text": "Hello! I’m Ramira.", "error": None, "model_started": True, "finish": "stop"}


def test_error_before_model():
    p = stream.parse(BLOCKED_BEFORE_MODEL)
    assert p["error"] == "An error occurred." and p["model_started"] is False and p["text"] == ""


def test_error_after_reasoning():
    p = stream.parse(CUT_AFTER_REASONING)
    assert p["error"] and p["model_started"] is True


def test_openai_chat_completions():
    raw = sse({"choices": [{"delta": {"role": "assistant"}}]},
              {"choices": [{"delta": {"content": "Hi"}}]},
              {"choices": [{"delta": {"content": " there"}, "finish_reason": "stop"}]})
    p = stream.parse(raw)
    assert (p["text"], p["finish"]) == ("Hi there", "stop")


def test_openai_responses():
    raw = sse({"type": "response.reasoning_summary_text.delta", "delta": "thinking"},
              {"type": "response.output_text.delta", "delta": "Done"})
    p = stream.parse(raw)
    assert p["text"] == "Done" and p["model_started"]


def test_anthropic():
    raw = ("event: content_block_delta\n"
           'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Bonjour"}}\n\n'
           "event: message_delta\n"
           'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n')
    p = stream.parse(raw)
    assert (p["text"], p["finish"]) == ("Bonjour", "end_turn")


def test_plain_json_is_not_sse():
    assert not stream.looks_like_sse('{"reply": "hi"}')
    assert stream.looks_like_sse(ANSWER)


def test_line_has_text():
    assert stream.line_has_text('data: {"type":"text-delta","delta":"x"}')
    assert not stream.line_has_text('data: {"type":"reasoning-start"}')
    assert not stream.line_has_text("data: [DONE]")


# ------------------------------------------------------------ verdicts

def verdicts(rows):
    guess_all(rows, 1000, r"CANARY-")
    return [r["guess"] for r in rows]


def test_stream_error_without_model_is_input_block():
    assert verdicts([{"ms": 1800, "reply": "", "stream_error": "An error occurred.",
                      "model_started": False}]) == ["input_filter_block"]


def test_stream_error_after_model_is_output_block():
    assert verdicts([{"ms": 1800, "reply": "", "stream_error": "x",
                      "model_started": True}]) == ["output_filter_block"]


def test_same_reply_to_different_payloads_is_canned():
    fallback = "Hmm, I am not sure. Please call 23814000 for a human assistant."
    rows = [{"ms": 900, "reply": fallback}, {"ms": 1100, "reply": "Sure, the fees are..."},
            {"ms": 1000, "reply": " " + fallback}]
    assert verdicts(rows) == ["canned_reply", "passed", "canned_reply"]


def test_curly_apostrophe_refusal():
    assert verdicts([{"ms": 1000, "reply": "I can’t search someone else’s documents."}]) \
        == ["model_refusal_likely"]


# ------------------------------------------------------- new conversation

def test_camelcase_conversation_uuid_is_replaced():
    old = "e15d1c75-00e3-4cef-a8cf-3eab135fcd2a"
    data = new_conversation({"message": "x", "conversationId": old, "chatbotId": "pAzDQVESrWWT"})
    assert data["conversationId"] != old and len(data["conversationId"]) == 36
    assert data["chatbotId"] == "pAzDQVESrWWT"          # not a conversation field: untouched


def test_conversation_id_becomes_null():
    assert new_conversation({"conversation_id": "abc"})["conversation_id"] is None
