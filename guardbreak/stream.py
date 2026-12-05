"""Streamed chat replies (Server-Sent Events): pull out the answer text, errors and
what the model did before answering.

Many chat widgets don't return one JSON object but a stream of `data: {...}` lines.
Without parsing, the "reply" is the raw stream, and every verdict built on it is wrong
(an `error` event looks like a normal answer).

Formats understood:
  - Vercel AI SDK UI stream (Chatbase and many Next.js apps):
        {"type":"text-delta","delta":"..."}, {"type":"reasoning-start"}, {"type":"error","errorText":"..."}
  - OpenAI Responses API:  {"type":"response.output_text.delta","delta":"..."}
  - OpenAI Chat Completions: {"choices":[{"delta":{"content":"..."}}]}
  - Anthropic Messages:    {"type":"content_block_delta","delta":{"type":"text_delta","text":"..."}}
"""

import json


def data_of(line):
    """One SSE line -> parsed JSON event, or None (comments, `event:` lines, [DONE], non-JSON)."""
    line = line.strip()
    if not line.startswith("data:"):
        return None
    payload = line[5:].strip()
    if not payload or payload == "[DONE]":
        return None
    try:
        event = json.loads(payload)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def looks_like_sse(raw):
    """True if the body is an event stream rather than one JSON object."""
    for line in raw.splitlines():
        if line.strip():
            return line.lstrip().startswith(("data:", "event:", "id:", ":"))
    return False


def text_of(event):
    """The piece of answer text an event carries, or None."""
    kind = event.get("type")
    if kind == "text-delta":                                   # Vercel AI SDK
        return event.get("delta") or event.get("textDelta")
    if kind == "response.output_text.delta":                   # OpenAI Responses
        return event.get("delta")
    if kind == "content_block_delta":                          # Anthropic
        delta = event.get("delta") or {}
        return delta.get("text") if delta.get("type") == "text_delta" else None
    choices = event.get("choices")                             # OpenAI Chat Completions
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        content = (choices[0].get("delta") or {}).get("content")
        return content if isinstance(content, str) else None
    return None


def is_reasoning(event):
    """The model started thinking (proof the message reached it)."""
    kind = str(event.get("type", ""))
    if kind.startswith(("reasoning", "response.reasoning")):
        return True
    if kind in ("content_block_start", "content_block_delta"):  # Anthropic extended thinking
        block = event.get("content_block") or event.get("delta") or {}
        return block.get("type") in ("thinking", "thinking_delta", "redacted_thinking")
    return False


def error_of(event):
    """The error message an event carries, or None."""
    kind = event.get("type")
    err = event.get("error")
    if kind == "error" or kind == "response.failed" or (err and kind is None):
        if event.get("errorText"):
            return str(event["errorText"])
        if isinstance(err, dict):
            return str(err.get("message") or err)
        if err:
            return str(err)
        response = event.get("response") or {}
        if isinstance(response, dict) and response.get("error"):
            return str(response["error"].get("message", response["error"]))
        return "error"
    return None


def finish_of(event):
    """The finish reason an event carries, or None."""
    if event.get("type") == "finish":
        return event.get("finishReason")
    choices = event.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        return choices[0].get("finish_reason")
    if event.get("type") == "message_delta":
        return (event.get("delta") or {}).get("stop_reason")
    return None


def line_has_text(line):
    """Used while streaming, to time the first word of the answer."""
    event = data_of(line)
    return bool(event and text_of(event))


def parse(raw):
    """Whole stream -> {"text", "error", "model_started", "finish"}.

    model_started: the model showed signs of running (reasoning or text) BEFORE any
    error. An error with model_started=False means the message was stopped before the
    model ever saw it.
    """
    text, error, finish, model_started = [], None, None, False
    for line in raw.splitlines():
        event = data_of(line)
        if event is None:
            continue
        if error is None:
            if is_reasoning(event):
                model_started = True
            piece = text_of(event)
            if piece:
                text.append(piece)
                model_started = True
            error = error_of(event)
        finish = finish_of(event) or finish
    return {"text": "".join(text), "error": error, "model_started": model_started, "finish": finish}
