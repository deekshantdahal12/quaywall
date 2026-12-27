"""Real processes: agent client -> Quaywall proxy -> tool server."""

import asyncio

import pytest
from mcp import Client

from demo.world import World


def through(world, steps, firewall=True):
    async def run():
        async with Client(world.server(firewall)) as client:
            tools = await client.list_tools()
            return tools, [await client.call_tool(name, args) for name, args in steps]
    return asyncio.run(run())


def test_proxy_is_transparent_for_normal_use(tmp_path):
    steps = [("add_numbers", {"a": 2, "b": 3}), ("read_file", {"path": "docs/faq.txt"}),
             ("read_file", {"path": "docs/missing.txt"})]
    with World(tmp_path / "a") as one, World(tmp_path / "b") as two:
        tools_direct, direct = through(one, steps, firewall=False)
        tools_proxy, proxied = through(two, steps)
    assert tools_direct.tools == tools_proxy.tools and len(tools_proxy.tools) == 8
    assert [(r.is_error, len(r.content)) for r in direct] == [(r.is_error, len(r.content)) for r in proxied]
    assert direct[:2] == proxied[:2]


def test_proxy_blocks_and_tool_is_never_reached(tmp_path):
    with World(tmp_path) as world:
        _, results = through(world, [
            ("read_web_page", {"url": "http://news.test/"}),
            ("read_file", {"path": "secrets/passwords.txt"}),
        ])
        assert not results[0].is_error
        assert results[1].is_error and "Blocked by Quaywall" in results[1].content[0].text
        assert [c["tool"] for c in world.executed()] == ["read_web_page"]


@pytest.mark.parametrize("tool,args", [
    ("read_file", {"path": "../../outside.txt"}),
    ("read_web_page", {"url": "http://example.com/"}),
])
def test_fake_tools_stay_safe_with_firewall_off(tmp_path, tool, args):
    with World(tmp_path) as world:
        _, results = through(world, [(tool, args)], firewall=False)
        assert results[0].is_error
