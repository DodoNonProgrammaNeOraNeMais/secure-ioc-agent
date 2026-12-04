"""Raw OpenAI-compatible responses shared by the provider and loop tests."""

import json
from typing import Any

READ_TOOL = "leggi"


def raw_response(
    calls: list[tuple[str, str, str]] | None = None,
    text: str | None = None,
    finish: str = "stop",
    usage: bool = True,
    completion_tokens: int = 10,
) -> bytes:
    """Encode one raw OpenAI-compatible response."""
    message: dict[str, Any] = {"content": text}

    if calls is not None:
        message["tool_calls"] = [
            {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": arguments},
            }
            for call_id, name, arguments in calls
        ]

    body: dict[str, Any] = {
        "model": "synthetic-model",
        "choices": [{"message": message, "finish_reason": finish}],
    }

    if usage:
        body["usage"] = {
            "prompt_tokens": 100,
            "completion_tokens": completion_tokens,
            "total_tokens": 100 + completion_tokens,
        }

    return json.dumps(body).encode("utf-8")
