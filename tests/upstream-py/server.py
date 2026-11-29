"""A test upstream built with the official MCP Python SDK.

Its tools echo the arguments the SDK hands them, after its own validation,
so the gateway tests can see what a real server receives.
"""

import json
from typing import Annotated

import uvicorn
from pydantic import Field

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

mcp = MCPServer("test-upstream-py")


def echo(**args: object) -> str:
    return json.dumps(args)


@mcp.tool()
def plain(text: str) -> str:
    """A plain object: the SDK drops members it does not declare."""
    return echo(text=text)


@mcp.tool()
def fill(
    mode: Annotated[str, Field(json_schema_extra={"default": "gateway"})] = "server",
    zone: Annotated[str, Field(json_schema_extra={"default": "b", "x-mcp-header": "Zone"})] = "a",
) -> str:
    """Defaults, one of them carried in an Mcp-Param header.

    The schema advertises defaults other than the ones the SDK applies
    itself, so the echo shows whether the gateway filled them in.
    """
    return echo(mode=mode, zone=zone)


@mcp.tool()
def locate(
    count: int,
    region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})] = "us",
) -> str:
    """An annotated argument whose default the gateway's rules refuse."""
    return echo(count=count, region=region)


if __name__ == "__main__":
    # The test network is isolated, and the gateway reaches this server by
    # its service name, so it listens on every address and accepts that
    # name as its host.
    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=["upstream:8000"]),
    )
    uvicorn.run(app, host="0.0.0.0", port=8000)
