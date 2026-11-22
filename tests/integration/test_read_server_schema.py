"""The read MCP server never creates tables.

At start-up it opens the database read-only and only checks that the
tables its tools use exist; when one is missing it stops with a clear
message. Tables are created by setup, the seed commands and the
components that write. The checks also run on a read-only file, as when
the volume is mounted read-only in the container.
"""

import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest
from mcp import Client
from sqlalchemy import inspect

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import (
    READ_SERVER_TABLES,
    DatabaseSchemaError,
    create_database_schema,
)
from secure_ioc_agent.mcp_server import read_stdio
from secure_ioc_agent.mcp_server.read_stdio import create_stdio_server
from secure_ioc_agent.web.user_messages import user_message


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _url(path: Path) -> str:
    return f"sqlite+pysqlite:///{path.as_posix()}"


def _tables(path: Path) -> set[str]:
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        connection.close()


def _complete_database(path: Path) -> None:
    engine = create_sqlite_engine(_url(path))
    create_database_schema(engine)
    with create_session_factory(engine)() as session:
        customer = Customer(id="CUS-0001", name="Resegone Retail S.r.l.", status=CustomerStatus.ACTIVE)
        session.add(
            ValidationRequest(
                id="REQ-0001", customer=customer, status=ValidationRequestStatus.AWAITING_RESPONSE
            )
        )
        session.commit()
    engine.dispose()


def _drop(path: Path, table: str) -> None:
    connection = sqlite3.connect(path)
    connection.execute(f"DROP TABLE {table}")
    connection.commit()
    connection.close()


@pytest.fixture
def read_only() -> Iterator[list[Path]]:
    """Files made read-only by a test; write permission restored at the end."""
    paths: list[Path] = []
    yield paths
    for path in paths:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def _make_read_only(path: Path, registry: list[Path]) -> None:
    os.chmod(path, stat.S_IREAD)
    registry.append(path)


def test_read_server_tables_are_the_ones_its_tools_use() -> None:
    assert READ_SERVER_TABLES == frozenset(
        {
            "customers",
            "customer_contacts",
            "validation_requests",
            "indicators",
            "request_indicators",
            "received_messages",
            "blocklist_entries",
            "exception_entries",
        }
    )


def test_missing_database_file_is_refused_and_not_created(tmp_path: Path) -> None:
    path = tmp_path / "ioc.db"

    with pytest.raises(ValueError, match="does not exist"):
        create_stdio_server(str(path))

    assert not path.exists()


def test_empty_database_is_refused_without_creating_tables(tmp_path: Path) -> None:
    path = tmp_path / "ioc.db"
    sqlite3.connect(path).close()

    with pytest.raises(DatabaseSchemaError) as raised:
        create_stdio_server(str(path))

    assert "customers" in str(raised.value)
    assert _tables(path) == set()


def test_one_missing_table_is_named_and_not_created(tmp_path: Path) -> None:
    path = tmp_path / "ioc.db"
    _complete_database(path)
    _drop(path, "exception_entries")

    with pytest.raises(DatabaseSchemaError, match="exception_entries"):
        create_stdio_server(str(path))

    assert "exception_entries" not in _tables(path)


def test_tables_the_read_server_does_not_use_are_not_required(tmp_path: Path) -> None:
    # A database created before request_emails existed still works.
    path = tmp_path / "ioc.db"
    _complete_database(path)
    _drop(path, "request_emails")

    create_stdio_server(str(path))

    assert "request_emails" not in _tables(path)


@pytest.mark.anyio
async def test_read_only_complete_database_is_served(
    tmp_path: Path,
    read_only: list[Path],
) -> None:
    path = tmp_path / "ioc.db"
    _complete_database(path)
    _make_read_only(path, read_only)

    async with Client(create_stdio_server(str(path))) as client:
        result = await client.call_tool("get_validation_request", {"request_id": "REQ-0001"})

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["customer_id"] == "CUS-0001"


def test_read_only_incomplete_database_gives_the_schema_message(
    tmp_path: Path,
    read_only: list[Path],
) -> None:
    path = tmp_path / "ioc.db"
    _complete_database(path)
    _drop(path, "blocklist_entries")
    _make_read_only(path, read_only)

    with pytest.raises(DatabaseSchemaError, match="blocklist_entries"):
        create_stdio_server(str(path))


def test_the_server_engine_cannot_write(tmp_path: Path) -> None:
    path = tmp_path / "ioc.db"
    _complete_database(path)
    engine = read_stdio.open_read_engine(str(path))

    with (
        engine.connect() as connection,
        pytest.raises(Exception, match="readonly|read-only|query_only|attempt to write"),
    ):
        connection.exec_driver_sql("CREATE TABLE intruder (id INTEGER)")

    engine.dispose()
    assert "intruder" not in _tables(path)
    engine = create_sqlite_engine(_url(path))
    assert not inspect(engine).has_table("intruder")
    engine.dispose()


def test_main_stops_with_an_italian_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "ioc.db"
    sqlite3.connect(path).close()
    monkeypatch.setattr("sys.argv", ["read_stdio", "--database", str(path)])

    with pytest.raises(SystemExit) as exit_info:
        read_stdio.main()

    assert exit_info.value.code == 1
    error = capsys.readouterr().err
    assert error.startswith("Errore: ")
    assert "mancano le tabelle" in error
    assert "customers" in error


def test_schema_message_is_translated() -> None:
    message = user_message(
        "Database schema is incomplete: missing tables customers, indicators"
    )

    assert message.startswith("Il database non è pronto: mancano le tabelle customers, indicators.")
