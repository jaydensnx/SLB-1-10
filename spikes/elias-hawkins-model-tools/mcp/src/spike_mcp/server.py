#!/usr/bin/env python3
"""Minimal stdio MCP server for the tool-call spike."""

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("spike")


@mcp.tool()
def add(a: float, b: float) -> float:
    """Add two numbers and return their sum."""
    return a + b


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
