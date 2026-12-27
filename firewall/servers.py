"""Connects to one or more real MCP servers and offers their tools as one list."""

import logging
import re
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import yaml
from mcp import Client, StdioServerParameters
from mcp.types import Tool
from pydantic import Field, model_validator

from firewall.policy import Strict

log = logging.getLogger("quaywall")
SEPARATOR = "__"


class ServerConfig(Strict):
    command: Annotated[list[str], Field(min_length=1)] | None = None
    url: str | None = None

    @model_validator(mode="after")
    def one_kind(self):
        if (self.command is None) == (self.url is None):
            raise ValueError("a server needs either command or url")
        if self.url:
            parts = urlsplit(self.url)
            if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
                raise ValueError("only servers on this computer are supported, like http://127.0.0.1:9000/mcp")
        return self

    def target(self):
        if self.url:
            return self.url
        return StdioServerParameters(command=self.command[0], args=self.command[1:])


class ServersFile(Strict):
    servers: Annotated[dict[str, ServerConfig], Field(min_length=1)]

    @model_validator(mode="after")
    def simple_names(self):
        for name in self.servers:
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
                raise ValueError(f"server name {name!r} may only use a-z, 0-9 and single dashes")
        return self


def load_servers(path: Path) -> dict[str, ServerConfig]:
    return ServersFile.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8"))).servers


class ToolServers:
    """With several servers, each tool is named server__tool.

    So a bad server cannot offer a tool with the same name as a trusted one.
    """

    def __init__(self, targets: dict[str, object], prefix: bool):
        self.targets, self.prefix = targets, prefix
        self.clients: dict[str, Client] = {}
        self._stack = AsyncExitStack()

    async def __aenter__(self):
        await self._stack.__aenter__()
        for name, target in self.targets.items():
            try:
                self.clients[name] = await self._stack.enter_async_context(Client(target))
            except Exception:
                # One broken server must not stop the others. Its tools do not exist.
                log.exception("server %s could not start", name)
        if not self.clients:
            await self._stack.aclose()
            raise RuntimeError("no tool server could be started")
        return self

    async def __aexit__(self, *error):
        await self._stack.__aexit__(*error)

    def _find(self, public_name: str) -> tuple[str, str]:
        if not self.prefix:
            return next(iter(self.clients)), public_name
        server, _, tool = public_name.partition(SEPARATOR)
        if server not in self.clients or not tool:
            raise KeyError(public_name)
        return server, tool

    async def _tools_of(self, server: str) -> dict[str, Tool]:
        """All tools of one server, by public name, read fresh every time."""
        tools: dict[str, Tool] = {}
        cursor = None
        for _ in range(100):
            page = await self.clients[server].list_tools(cursor=cursor, cache_mode="bypass")
            for tool in page.tools:
                name = f"{server}{SEPARATOR}{tool.name}" if self.prefix else tool.name
                if name in tools:
                    raise ValueError(f"server {server} offers two tools called {tool.name}")
                tools[name] = tool
            cursor = page.next_cursor
            if not cursor:
                return tools
        raise ValueError(f"server {server} never finishes its tool list")

    async def list(self) -> dict[str, Tool]:
        everything: dict[str, Tool] = {}
        for server in self.clients:
            try:
                everything |= await self._tools_of(server)
            except Exception:
                log.exception("could not list the tools of %s", server)
        return everything

    async def get(self, public_name: str) -> Tool | None:
        try:
            server, _ = self._find(public_name)
        except KeyError:
            return None
        return (await self._tools_of(server)).get(public_name)

    async def call(self, public_name: str, args: dict):
        server, tool = self._find(public_name)
        return await self.clients[server].call_tool(tool, args)
