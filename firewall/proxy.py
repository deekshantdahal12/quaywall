"""The MCP proxy. The agent starts this program instead of the real tool server.

python -m firewall.proxy --sandbox DIR --canaries FILE --db FILE -- python real_server.py
"""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent

from firewall.engine import Blocked, Firewall
from firewall.store import Store

ROOT = Path(__file__).resolve().parent.parent
log = logging.getLogger("quaywall")


def error_result(message: str) -> CallToolResult:
    # is_error lets the AI read the reason and carry on with other work.
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


def build_server(firewall: Firewall, downstream: Client) -> Server:
    async def list_tools(ctx, params):
        return await downstream.list_tools(cursor=params.cursor if params else None, cache_mode="bypass")

    async def call_tool(ctx, params):
        args = params.arguments or {}
        try:
            return await firewall.call(params.name, args, lambda: downstream.call_tool(params.name, args))
        except Blocked as blocked:
            return error_result(str(blocked))
        except Exception:
            log.exception("tool call failed")
            return error_result("The tool failed or took too long. Quaywall returned no result.")

    # Only tools are offered. Resources and prompts do not exist through this
    # proxy, so they cannot be used to go around the checks.
    return Server("quaywall", on_list_tools=list_tools, on_call_tool=call_tool)


async def main() -> None:
    parser = argparse.ArgumentParser(description="Quaywall MCP proxy")
    parser.add_argument("--policy", type=Path, default=ROOT / "rules" / "policy.yaml")
    parser.add_argument("--sandbox", type=Path, required=True)
    parser.add_argument("--canaries", type=Path, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("server", nargs="+", help="the command that starts the real MCP server")
    options = parser.parse_args()

    # stdout belongs to MCP messages, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    firewall = Firewall(options.policy, options.canaries, options.sandbox, Store(options.db))
    command, *args = options.server
    async with Client(StdioServerParameters(command=command, args=args)) as downstream:
        server = build_server(firewall, downstream)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
