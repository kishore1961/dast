## manager.py

from __future__ import annotations
import json
import logging
from contextlib import AsyncExitStack
from typing import Any, Dict, List, Optional, Tuple

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config.schema import ServerConfig
from core.exceptions import ServerError
from tools.registry import ToolRegistry

logger = logging.getLogger(__name__)


class MCPServerManager:
    """Manages connections to MCP tool servers."""

    def __init__(self, registry: ToolRegistry,
                 tool_skills: Dict[str, Any] | None = None):
        self._registry = registry
        self._tool_skills = tool_skills or {}
        self._sessions: Dict[str, ClientSession] = {}
        self._tool_to_server: Dict[str, str] = {}
        self._tool_to_session: Dict[str, ClientSession] = {}
        self._stack = AsyncExitStack()

    async def connect_servers(
        self,
        server_configs: Dict[str, ServerConfig],
        allowed_servers: List[str] | None = None,
    ) -> List[str]:
        await self._stack.__aenter__()
        connected = []

        servers_to_connect = allowed_servers or list(server_configs.keys())

        for server_name in servers_to_connect:
            config = server_configs.get(server_name)
            if not config:
                logger.warning("Unknown server: %s, skipping", server_name)
                continue
            try:
                await self._connect_server(server_name, config)
                connected.append(server_name)
                logger.info("Connected to %s", server_name)
            except Exception as e:
                logger.error("Failed to connect to %s: %s", server_name, e)

        return connected

    async def _connect_server(self, server_name: str, config: ServerConfig) -> None:
        server_params = StdioServerParameters(
            command=config.command,
            args=config.args,
        )
        read, write = await self._stack.enter_async_context(
            stdio_client(server_params)
        )
        session = await self._stack.enter_async_context(
            ClientSession(read, write)
        )
        await session.initialize()
        self._sessions[server_name] = session

        result = await session.list_tools()
        for tool in result.tools:
            self._tool_to_server[tool.name] = server_name
            self._tool_to_session[tool.name] = session

            # Register in ToolRegistry
            skill = self._tool_skills.get(tool.name, {})
            self._registry.register(
                name=tool.name,
                server=server_name,
                description=tool.description or "",
                tool_skills=skill,
            )
            logger.debug("  Registered: %s (from %s)", tool.name, server_name)

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict:
        session = self._tool_to_session.get(tool_name)
        if not session:
            raise ServerError(
                f"No session for tool: {tool_name}",
                server=self._tool_to_server.get(tool_name, "unknown"),
            )
        result = await session.call_tool(tool_name, arguments)
        return json.loads(result.content[0].text)

    def get_server_for_tool(self, tool_name: str) -> str:
        return self._tool_to_server.get(tool_name, "unknown")

    def get_connected_servers(self) -> List[str]:
        return list(self._sessions.keys())

    async def close(self) -> None:
        await self._stack.aclose()
        logger.info("All MCP servers disconnected")