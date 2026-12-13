"""One chat call to any OpenAI-compatible server (Ollama, llama.cpp, LM Studio, vLLM, Unsloth Studio).

Env: LABBOTS_BASE_URL (default: Ollama's /v1), LABBOTS_MODEL, optional LABBOTS_API_KEY."""

import json
import os
import urllib.request

DEFAULT_MODEL = "qwen4:35b-a3b"


def default_model() -> str:
    """The model every bot uses unless it sets its own override variable."""
    return os.environ.get("LABBOTS_MODEL", DEFAULT_MODEL)


def chat(messages: list[dict], model: str | None = None, timeout: int = 600, **extra) -> str:
    """POST `messages` to {LABBOTS_BASE_URL}/chat/completions and return the reply text.

    Thinking is switched off. `extra` fields (e.g. temperature=0) are added to the request body.
    Raises on any HTTP or connection error: callers decide how to handle an unavailable model."""
    base_url = os.environ.get("LABBOTS_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
    body = {"model": model or default_model(), "messages": messages,
            "chat_template_kwargs": {"enable_thinking": False}, **extra}
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("LABBOTS_API_KEY")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(f"{base_url}/chat/completions", json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())["choices"][0]["message"]["content"]
