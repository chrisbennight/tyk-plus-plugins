"""A test upstream built with the official MCP Python SDK.

Its tools echo the arguments the SDK hands them, after its own validation,
so the gateway tests can see what a real server receives.
"""

import json
from typing import Annotated

import uvicorn
from pydantic import BaseModel, Field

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


class Filter(BaseModel):
    path: str


class Page(BaseModel):
    page_id: str


class Database(BaseModel):
    database_id: str


@mcp.tool()
def find(
    filter: Filter,
    target: Page | Database | None = None,
    paths: str | list[str] | None = None,
) -> str:
    """Arguments some clients send as JSON strings: a model, which the schema
    places under $defs, and an optional union of models.

    The SDK would parse an object sent as a string itself, keeping the last
    copy of a repeated member, so the echo shows whether the gateway read it
    first. paths allows a string as well as a list, so the gateway forwards
    a string as sent, and the SDK still parses one holding a JSON list.
    """
    received: dict[str, object] = {"filter": filter.model_dump()}
    if target is not None:
        received["target"] = target.model_dump()
    if paths is not None:
        received["paths"] = paths
    return echo(**received)


class Item(BaseModel):
    item_id: int
    limit: int


@mcp.tool()
def item(target: Item) -> str:
    """A model holding integers, which a client may send as strings inside
    it; the schema places the model under $defs.
    """
    return echo(target=target.model_dump())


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
