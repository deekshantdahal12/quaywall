"""The MCP proxy. The agent starts this program instead of the real tool servers.

One server:       python -m firewall.proxy --sandbox DIR --canaries FILE --db FILE -- python server.py
Several servers:  python -m firewall.proxy --sandbox DIR --canaries FILE --db FILE --servers servers.yaml
"""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from mcp import StdioServerParameters
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, ListToolsResult, TextContent

from firewall.engine import Blocked, Firewall
from firewall.servers import ToolServers, load_servers
from firewall.store import Store
from firewall.tools import ToolBook

ROOT = Path(__file__).resolve().parent.parent
log = logging.getLogger("quaywall")


def error_result(message: str) -> CallToolResult:
    # is_error lets the AI read the reason and carry on with other work.
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


def build_server(firewall: Firewall, servers: ToolServers) -> Server:
    book = ToolBook(firewall.store, firewall.policy, firewall.detector)

    async def list_tools(ctx, params):
        shown = []
        for name, tool in (await servers.list()).items():
            problem = book.check(name, tool)
            # Even the text of a bad tool can trick the AI, so do not pass it on.
            if problem is None or firewall.monitoring:
                shown.append(tool.model_copy(update={"name": name}))
        return ListToolsResult(tools=shown)

    async def call_tool(ctx, params):
        name, args = params.name, params.arguments or {}

        async def review() -> str | None:
            # Look at the definition again for every call, so a change is noticed at once.
            tool = await servers.get(name)
            return book.check(name, tool) if tool else "No connected server offers this tool."

        try:
            return await firewall.call(name, args, lambda: servers.call(name, args), review)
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
    parser.add_argument("--policy", type=Path, default=ROOT / "rules" / "balanced.yaml",
                        help="rules/strict.yaml, rules/balanced.yaml or rules/developer.yaml")
    parser.add_argument("--sandbox", type=Path, required=True)
    parser.add_argument("--canaries", type=Path, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--servers", type=Path, help="a YAML file with several servers")
    parser.add_argument("server", nargs="*", help="the command that starts one MCP server")
    options = parser.parse_args()
    if bool(options.servers) == bool(options.server):
        parser.error("use either --servers FILE or -- COMMAND")

    # stdout belongs to MCP messages, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    if options.servers:
        targets = {name: config.target() for name, config in load_servers(options.servers).items()}
    else:
        targets = {"tools": StdioServerParameters(command=options.server[0], args=options.server[1:])}

    firewall = Firewall(options.policy, options.canaries, options.sandbox, Store(options.db))
    async with ToolServers(targets, prefix=bool(options.servers)) as servers:
        firewall.start(list(servers.clients))
        server = build_server(firewall, servers)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
