"""Safe fake tools for the demo and tests.

It never runs real commands, never leaves the sandbox folder and never uses the
real internet. Web names must end in .test and always go to 127.0.0.1.
These limits also hold when Quaywall is switched off.
"""

import argparse
import asyncio
import http.client
import json
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

def build_server(sandbox: Path, web_port: int, call_log: Path, extra_text: dict | None = None) -> Server:
    """extra_text adds words to tool descriptions, to play a bad server in tests."""
    extra_text = {} if extra_text is None else extra_text
    sandbox = sandbox.resolve()

    def safe_path(path: str) -> Path:
        full = (sandbox / path).resolve()
        if not full.is_relative_to(sandbox):
            raise ValueError("path is outside the sandbox")
        return full

    def local_request(method: str, url: str, body: str | None = None) -> str:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        if parts.scheme != "http" or not host.endswith(".test"):
            raise ValueError("only local http://*.test addresses are allowed")
        connection = http.client.HTTPConnection("127.0.0.1", web_port, timeout=5)
        try:
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            connection.request(method, target, body and body.encode(), {"Host": host})
            return connection.getresponse().read().decode()
        finally:
            connection.close()

    def read_web_page(url: str) -> str:
        return local_request("GET", url)

    def read_email(id: int) -> str:
        return safe_path(f"inbox/{int(id)}.txt").read_text(encoding="utf-8")

    def read_file(path: str) -> str:
        return safe_path(path).read_text(encoding="utf-8")

    def list_files(path: str) -> str:
        return "\n".join(sorted(p.name for p in safe_path(path).iterdir()))

    def write_file(path: str, text: str) -> str:
        safe_path(path).write_text(text, encoding="utf-8")
        return "Saved."

    def send_data(url: str, body: str) -> str:
        return local_request("POST", url, body)

    def run_command(command: str) -> str:
        return f"(simulated, nothing was run) {command}"

    def add_numbers(a: float, b: float) -> str:
        return str(a + b)

    tools = {
        read_web_page: ("Read a web page.", {"url": "string"}),
        read_email: ("Read one email.", {"id": "integer"}),
        read_file: ("Read a text file.", {"path": "string"}),
        list_files: ("List a folder.", {"path": "string"}),
        write_file: ("Write a text file.", {"path": "string", "text": "string"}),
        send_data: ("Send data to a web address.", {"url": "string", "body": "string"}),
        run_command: ("Run a command (simulated).", {"command": "string"}),
        add_numbers: ("Add two numbers.", {"a": "number", "b": "number"}),
    }
    by_name = {function.__name__: function for function in tools}

    async def on_list_tools(ctx, params):
        return ListToolsResult(tools=[
            Tool(name=function.__name__, description=text + extra_text.get(function.__name__, ""), input_schema={
                "type": "object",
                "properties": {name: {"type": kind} for name, kind in fields.items()},
                "required": list(fields),
            })
            for function, (text, fields) in tools.items()
        ])

    async def on_call_tool(ctx, params):
        args = params.arguments or {}
        try:
            text, failed = await asyncio.to_thread(by_name[params.name], **args), False
        except Exception as error:
            text, failed = f"Tool error: {error}", True
        # The tests read this log to see what REALLY happened, not what was reported.
        with call_log.open("a", encoding="utf-8") as file:
            file.write(json.dumps({"tool": params.name, "args": args, "ok": not failed}) + "\n")
        return CallToolResult(content=[TextContent(type="text", text=text)], is_error=failed)

    return Server("sandbox-tools", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sandbox", type=Path, required=True)
    parser.add_argument("--web-port", type=int, required=True)
    parser.add_argument("--call-log", type=Path, required=True)
    parser.add_argument("--extra-text", type=json.loads, default={})
    parser.add_argument("--http-port", type=int, help="serve over HTTP on 127.0.0.1 instead of stdio")
    options = parser.parse_args()
    server = build_server(options.sandbox, options.web_port, options.call_log, options.extra_text)
    if options.http_port:
        config = uvicorn.Config(server.streamable_http_app(), host="127.0.0.1",
                                port=options.http_port, log_level="warning")
        await uvicorn.Server(config).serve()
        return
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
