import asyncio
import os
import sys
from pathlib import Path

from jxpi.indexer import Indexer


def test_real_stdio_server_handshake_tools_and_validation(db, project):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    Indexer(db).scan(project["id"])

    async def exercise():
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "jxpi.mcp_server", "--home", str(db.settings.storage_dir)],
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        )
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write) as session:
                hello = await session.initialize()
                assert hello.serverInfo.name == "jxpi"
                listed = await session.list_tools()
                tools = {tool.name: tool for tool in listed.tools}
                assert len(tools) >= 39
                assert tools["hybrid_search"].inputSchema["additionalProperties"] is False
                assert tools["hybrid_search"].outputSchema["additionalProperties"] is False
                requests = {
                    "health_check": {},
                    "verify_database": {},
                    "get_index_status": {},
                    "list_projects": {},
                    "get_project_overview": {"repository": project["id"]},
                    "get_project_status": {"repository": project["id"]},
                    "get_project_structure": {"repository": project["id"]},
                    "hybrid_search": {"query": "authentication"},
                    "search_code": {"query": "authorize"},
                    "semantic_search": {"query": "account permission"},
                    "search_documentation": {"query": "authentication"},
                    "search_symbols": {"query": "authorize"},
                    "get_file_context": {"repository": project["id"], "path": "app.py"},
                    "get_symbol": {"repository": project["id"], "symbol": "authorize"},
                    "get_class": {"repository": project["id"], "symbol": "UserStore"},
                    "find_callers": {"repository": project["id"], "node": "authorize"},
                    "find_callees": {"repository": project["id"], "node": "users"},
                    "find_references": {"query": "authorize"},
                    "find_implementations": {"query": "Base"},
                    "get_import_graph": {"repository": project["id"]},
                    "get_architecture": {"repository": project["id"]},
                    "get_component_details": {
                        "repository": project["id"],
                        "component": "api_communication",
                    },
                    "get_dependency_graph": {"repository": project["id"]},
                    "trace_execution_path": {"repository": project["id"], "node": "users"},
                    "analyze_change_impact": {"repository": project["id"], "node": "authorize"},
                    "get_api_endpoints": {"repository": project["id"]},
                    "get_database_schema": {"repository": project["id"]},
                    "find_database_usage": {"query": "users"},
                    "search_investigations": {},
                    "search_decisions": {},
                    "verify_index_freshness": {"repository": project["id"]},
                    "get_coding_context": {
                        "repository": project["id"],
                        "task": "account authentication",
                        "max_chars": 8000,
                    },
                    "update_index": {"repository": project["id"]},
                    "request_deep_analysis": {"repository": project["id"]},
                }
                for name, arguments in requests.items():
                    response = await session.call_tool(name, arguments)
                    assert not response.isError, (name, response)
                    assert response.structuredContent["ok"], name
                saved = await session.call_tool(
                    "save_investigation",
                    {
                        "record": {
                            "repository": project["id"],
                            "title": "Bug",
                            "problem": "Lookup fails",
                        }
                    },
                )
                record_id = saved.structuredContent["data"]["id"]
                assert not (
                    await session.call_tool("get_investigation", {"record_id": record_id})
                ).isError
                assert not (
                    await session.call_tool(
                        "update_investigation",
                        {
                            "investigation_id": record_id,
                            "record": {
                                "repository": project["id"],
                                "title": "Bug",
                                "problem": "Lookup fails",
                                "status": "INVESTIGATING",
                            },
                        },
                    )
                ).isError
                saved = await session.call_tool(
                    "save_architecture_decision",
                    {
                        "record": {
                            "repository": project["id"],
                            "title": "SQLite",
                            "context": "Local",
                            "selected_solution": "SQLite",
                            "reasoning": "Atomic",
                        }
                    },
                )
                assert not saved.isError
                assert not (
                    await session.call_tool(
                        "get_architecture_decision",
                        {"record_id": saved.structuredContent["data"]["id"]},
                    )
                ).isError
                assert (
                    await session.call_tool("hybrid_search", {"query": "test", "limit": 1000})
                ).isError
                assert (await session.call_tool("health_check", {"unexpected": "value"})).isError
                assert (
                    await session.call_tool(
                        "get_file_context", {"repository": project["id"], "path": "../private"}
                    )
                ).isError

    # The restricted Windows token cannot create overlapped named pipes. The SDK
    # supports a genuine stdio Popen fallback on selector loops.
    if sys.platform == "win32":
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            runner.run(asyncio.wait_for(exercise(), 60))
    else:
        asyncio.run(asyncio.wait_for(exercise(), 60))
