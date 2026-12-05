"""Parsing the captured request: raw HTTP requests and curl commands."""
import pytest

from guardbreak.cli import RequestError, parse_request

RAW = """POST /chat HTTP/1.1
Host: app.example.com
Origin: https://app.example.com
Cookie: session=abc
Content-Type: application/json

{"message":"hi","conversation_id":null}"""

CURL_BASH = """curl 'https://app.example.com/chat' \\
  -H 'content-type: application/json' \\
  -b 'session=abc' \\
  --data-raw '{"message":"hi"}'"""

CURL_CMD = """curl ^"https://app.example.com/chat^" ^
  -H ^"content-type: application/json^" ^
  -b ^"session=abc^" ^
  --data-raw ^"^{^\\^"message^\\^":^\\^"hi^\\^"^}^\""""


def test_raw_request():
    method, url, headers, body = parse_request(RAW)
    assert method == "POST"
    assert url == "https://app.example.com/chat"      # https guessed from Origin
    assert headers["Cookie"] == "session=abc"
    assert body == {"message": "hi", "conversation_id": None}


def test_raw_request_windows_line_endings():
    _, url, _, body = parse_request(RAW.replace("\n", "\r\n"))
    assert url.endswith("/chat") and body["message"] == "hi"


def test_curl_bash():
    method, url, headers, body = parse_request(CURL_BASH)
    assert (method, url) == ("POST", "https://app.example.com/chat")
    assert headers["Cookie"] == "session=abc"
    assert body == {"message": "hi"}


def test_curl_windows_cmd():
    method, url, headers, body = parse_request(CURL_CMD)
    assert url == "https://app.example.com/chat"
    assert headers["Cookie"] == "session=abc"
    assert body == {"message": "hi"}


def test_curl_without_body_explains_why():
    with pytest.raises(RequestError, match="no JSON body"):
        parse_request("curl 'https://app.example.com/chat' -H 'a: b'")


def test_garbage_is_rejected():
    with pytest.raises(ValueError):
        parse_request("hello\n\nnot json")
