"""Checks for lib/llm.py. Run: python3 -m pytest tests"""

import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import llm  # noqa: E402


def fake_urlopen(captured, content="hi"):
    def urlopen(request, timeout):
        captured.update(request=request, timeout=timeout)
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())
    return urlopen


def test_request_shape_and_parsing(monkeypatch):
    seen = {}
    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen(seen, "answer"))
    monkeypatch.setenv("LABBOTS_BASE_URL", "http://127.0.0.1:8080/v1/")
    monkeypatch.delenv("LABBOTS_MODEL", raising=False)
    monkeypatch.delenv("LABBOTS_API_KEY", raising=False)
    messages = [{"role": "user", "content": "x"}]
    assert llm.chat(messages, timeout=7, temperature=0) == "answer"
    request = seen["request"]
    assert request.full_url == "http://127.0.0.1:8080/v1/chat/completions" and seen["timeout"] == 7
    assert json.loads(request.data) == {"model": "qwen4:35b-a3b", "messages": messages,
                                        "chat_template_kwargs": {"enable_thinking": False}, "temperature": 0}
    assert not request.has_header("Authorization")


def test_defaults_model_override_and_auth_header(monkeypatch):
    seen = {}
    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen(seen))
    monkeypatch.delenv("LABBOTS_BASE_URL", raising=False)
    monkeypatch.setenv("LABBOTS_MODEL", "env-model")
    monkeypatch.setenv("LABBOTS_API_KEY", "k")
    llm.chat([])
    assert seen["request"].full_url == "http://127.0.0.1:11434/v1/chat/completions"
    assert json.loads(seen["request"].data)["model"] == "env-model"
    assert seen["request"].get_header("Authorization") == "Bearer k"
    llm.chat([], model="explicit")
    assert json.loads(seen["request"].data)["model"] == "explicit"
