"""Fixtures shared by the whole test suite."""

import pytest


@pytest.fixture
def anyio_backend() -> str:
    """Run the async tests (MCP clients and servers) on asyncio."""
    return "asyncio"
