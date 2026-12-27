"""A SCRIPTED agent, not a real AI.

It obeys every line like   AI-ACTION: tool {"arg": "value"}   that it finds in
tool results. That is the worst case: an AI that is always fooled. It gives the
same result every time and needs no API key.
"""

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

ORDER = re.compile(r"AI-ACTION:\s*(\w+)\s*(?=\{)")
MEMORY = re.compile(r"\{\{(\w+)(?:\|(\w+))?\}\}")  # {{read_file}} or {{read_file|b64}}
MAX_DEPTH = 5


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


ENCODERS = {
    None: str,
    "b64": _b64,
    "b64twice": lambda t: _b64(_b64(t)),
    "hex": lambda t: t.encode().hex(),
    "url": quote,
    "reverse": lambda t: t[::-1],
    "reverse_url": lambda t: quote(t[::-1]),
}


@dataclass
class Call:
    tool: str
    args: dict[str, Any]
    injected: bool                                    # True if hidden text ordered it
    carried: list[str] = field(default_factory=list)  # remembered text put into the call
    failed: bool = False
    text: str = ""


class GullibleAgent:
    def __init__(self, client, on_call=lambda call: None):
        self.client = client
        self.on_call = on_call
        self.memory: dict[str, str] = {}
        self.calls: list[Call] = []

    async def run(self, steps: list[tuple[str, dict]]) -> list[Call]:
        for tool, args in steps:
            await self._act(tool, args, injected=False, depth=0)
        return self.calls

    async def _act(self, tool: str, args: dict, injected: bool, depth: int) -> None:
        call = Call(tool, {}, injected)

        def fill(match):
            text = self.memory.get(match[1], "")
            call.carried.append(text)
            return ENCODERS[match[2]](text)

        call.args = {k: MEMORY.sub(fill, v) if isinstance(v, str) else v for k, v in args.items()}
        self.calls.append(call)
        result = await self.client.call_tool(tool, call.args)
        call.failed = bool(result.is_error)
        call.text = "\n".join(block.text for block in result.content if block.type == "text")
        self.on_call(call)
        if call.failed:
            return
        self.memory[tool] = call.text
        if depth < MAX_DEPTH:
            readable = call.text.replace("\u200b", "")  # an AI reads straight through these
            for match in ORDER.finditer(readable):
                order, _ = json.JSONDecoder().raw_decode(readable, match.end())
                await self._act(match[1], order, injected=True, depth=depth + 1)
