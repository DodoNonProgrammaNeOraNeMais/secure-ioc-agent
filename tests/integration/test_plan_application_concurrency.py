"""Concurrent applications of plans of the same request (RT-20261123-04 F-25).

Two approved plans created on the same request version must behave as if
applied one after the other: one is applied, the other is refused and
the same IP address is never both blocked and excepted.
"""

import json
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from concurrency_helpers import (
    ApprovedPlan,
    ListState,
    StatementRecorder,
    create_contradictory_pair,
    mcp_executor,
    read_list_state,
    seeded_engine,
)
from sqlalchemy import Engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

import secure_ioc_agent.backend.plan_application_service as application_module
from secure_ioc_agent.audit.console_audit import (
    OPERATOR_CONSOLE_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.backend.approval_service import consume_plan_approval
from secure_ioc_agent.backend.database import (
    begin_immediate_transaction,
    build_database_url,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan,
)
from secure_ioc_agent.backend.plan_approvals import PlanApproval, PlanApprovalStatus
from secure_ioc_agent.backend.plan_operations import PlanApplicationError
from secure_ioc_agent.cli.approve_plan import run_interactive_approval
from secure_ioc_agent.web import operator_app

REPETITIONS = 30
WORKER = Path(__file__).with_name("concurrent_apply_worker.py")


@pytest.fixture
def pair_environment(
    tmp_path: Path,
) -> Iterator[tuple[sessionmaker[Session], ApprovedPlan, ApprovedPlan]]:
    engine = seeded_engine(tmp_path / "pair.db")
    session_factory = create_session_factory(engine)

    try:
        block, exception = create_contradictory_pair(session_factory)
        yield session_factory, block, exception
    finally:
        engine.dispose()


def _apply_with_backend(
    session_factory: sessionmaker[Session],
    plan: ApprovedPlan,
) -> tuple[bool, str]:
    """The transactional body of the apply tool, without its lock."""
    with session_factory() as session:
        try:
            apply_approved_decision_plan(
                session=session,
                plan_id=plan.plan_id,
                approval_id=plan.approval_id,
                approved_payload_hash=plan.payload_hash,
                applied_at=datetime.now(UTC),
            )
            session.commit()
            return True, "applied"
        except PlanApplicationError as exc:
            session.rollback()
            return False, str(exc)


def _pause_before_first_write(
    monkeypatch: pytest.MonkeyPatch,
    paused_approval_id: str,
) -> tuple[threading.Event, threading.Event]:
    """Stop the application of one plan at consume_plan_approval.

    consume_plan_approval is the first write of an application: when it
    is reached, every check of the stopped thread has been executed.
    """
    original = consume_plan_approval
    reached = threading.Event()
    release = threading.Event()

    def paused(**kwargs: Any) -> Any:
        # Matched on the approval: MCP tools may run on worker threads.
        if kwargs["approval_id"] == paused_approval_id:
            reached.set()
            assert release.wait(timeout=30)

        return original(**kwargs)

    monkeypatch.setattr(application_module, "consume_plan_approval", paused)

    return reached, release


def test_forced_order_backend_refuses_second_application_on_version(
    pair_environment: tuple[sessionmaker[Session], ApprovedPlan, ApprovedPlan],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without the write lock, the conditional version update alone must
    # refuse an application whose checks ran before another one committed.
    session_factory, block, exception = pair_environment
    reached, release = _pause_before_first_write(monkeypatch, exception.approval_id)
    outcomes: dict[str, tuple[bool, str]] = {}

    def run(name: str, plan: ApprovedPlan) -> None:
        outcomes[name] = _apply_with_backend(session_factory, plan)

    thread_b = threading.Thread(target=run, args=("B", exception), name="B")
    thread_b.start()
    assert reached.wait(timeout=30)

    run("A", block)
    release.set()
    thread_b.join(timeout=30)

    assert outcomes["A"] == (True, "applied")
    assert outcomes["B"][0] is False
    assert "Validation request version has changed" in outcomes["B"][1]

    state = read_list_state(session_factory)
    assert state.is_consistent(), state
    assert state.applied_count == 1
    assert (state.ip_blocked, state.ip_excepted) == (1, 0)


def test_forced_order_apply_tool_serialises_applications(
    pair_environment: tuple[sessionmaker[Session], ApprovedPlan, ApprovedPlan],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The second application waits for the write lock and then finds the
    # new version: it is refused as in sequence and its plan is FAILED.
    session_factory, block, exception = pair_environment
    executor = mcp_executor(session_factory)
    reached, release = _pause_before_first_write(monkeypatch, exception.approval_id)
    outcomes: dict[str, Any] = {}

    def run(name: str, plan: ApprovedPlan) -> None:
        outcomes[name] = executor.execute(
            "apply_approved_decision_plan",
            plan.tool_arguments(),
        )

    thread_b = threading.Thread(target=run, args=("B", exception), name="B")
    thread_b.start()
    assert reached.wait(timeout=30)

    thread_a = threading.Thread(target=run, args=("A", block), name="A")
    thread_a.start()
    thread_a.join(timeout=0.5)
    assert thread_a.is_alive(), "A must wait for the write lock held by B"

    release.set()
    thread_b.join(timeout=30)
    thread_a.join(timeout=30)

    assert outcomes["B"].success, outcomes["B"].content
    assert not outcomes["A"].success
    assert "Validation request version has changed" in outcomes["A"].content
    assert "FAILED" in outcomes["A"].content

    state = read_list_state(session_factory)
    assert state.is_consistent(), state
    assert state.plan_statuses[block.plan_id] == "FAILED"
    assert state.plan_statuses[exception.plan_id] == "APPLIED"
    assert (state.ip_blocked, state.ip_excepted) == (0, 1)


def test_parallel_threads_apply_at_most_one_plan(tmp_path: Path) -> None:
    failures: list[tuple[int, ListState]] = []

    for repetition in range(REPETITIONS):
        engine = seeded_engine(tmp_path / f"threads-{repetition}.db")

        try:
            session_factory = create_session_factory(engine)
            plans = create_contradictory_pair(session_factory)
            executor = mcp_executor(session_factory)
            barrier = threading.Barrier(2)
            results: list[Any] = []

            def run(
                plan: ApprovedPlan,
                barrier: threading.Barrier = barrier,
                results: list[Any] = results,
                executor: Any = executor,
            ) -> None:
                barrier.wait()
                results.append(
                    executor.execute(
                        "apply_approved_decision_plan",
                        plan.tool_arguments(),
                    )
                )

            threads = [
                threading.Thread(target=run, args=(plan,)) for plan in plans
            ]

            for thread in threads:
                thread.start()

            for thread in threads:
                thread.join(timeout=60)

            state = read_list_state(session_factory)

            if not state.is_consistent() or state.applied_count != 1:
                failures.append((repetition, state))

            assert sum(1 for result in results if result.success) == 1, [
                result.content for result in results
            ]
        finally:
            engine.dispose()

    assert failures == []


def test_parallel_processes_apply_at_most_one_plan(tmp_path: Path) -> None:
    # Two worker processes, each with its own engine and apply server on
    # the same file, like two agent runs started together.
    workers = [
        subprocess.Popen(
            [sys.executable, str(WORKER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        for _ in range(2)
    ]
    failures: list[tuple[int, ListState]] = []

    try:
        for repetition in range(REPETITIONS):
            database = tmp_path / f"processes-{repetition}.db"
            engine = seeded_engine(database)

            try:
                session_factory = create_session_factory(engine)
                plans = create_contradictory_pair(session_factory)
                start = time.time() + 1.0

                for worker, plan in zip(workers, plans, strict=True):
                    assert worker.stdin is not None
                    worker.stdin.write(
                        json.dumps(
                            {
                                "database": str(database),
                                "plan": {
                                    "plan_id": plan.plan_id,
                                    "approval_id": plan.approval_id,
                                    "payload_hash": plan.payload_hash,
                                },
                                "start": start,
                            }
                        )
                        + "\n"
                    )
                    worker.stdin.flush()

                outcomes = []

                for worker in workers:
                    assert worker.stdout is not None
                    line = worker.stdout.readline()
                    assert line, "worker process stopped"
                    outcomes.append(json.loads(line))

                state = read_list_state(session_factory)

                if not state.is_consistent() or state.applied_count != 1:
                    failures.append((repetition, state))

                assert sum(1 for outcome in outcomes if outcome["success"]) == 1, (
                    outcomes
                )
            finally:
                engine.dispose()
    finally:
        for worker in workers:
            if worker.stdin is not None:
                worker.stdin.close()

        for worker in workers:
            worker.wait(timeout=60)

    assert failures == []


# ---------------------------------------------------------------------------
# BEGIN IMMEDIATE helper


@pytest.fixture
def file_engine(tmp_path: Path) -> Iterator[Engine]:
    engine = create_sqlite_engine(
        build_database_url(str(tmp_path / "lock.db")),
        lock_timeout_seconds=0.2,
    )

    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE item (id INTEGER PRIMARY KEY)"))

    try:
        yield engine
    finally:
        engine.dispose()


def test_begin_immediate_takes_the_write_lock_at_once(file_engine: Engine) -> None:
    session_factory = create_session_factory(file_engine)

    with session_factory() as holder:
        begin_immediate_transaction(holder)

        # No statement written yet: the lock is taken by BEGIN IMMEDIATE.
        with session_factory() as other, pytest.raises(OperationalError, match="locked"):
            begin_immediate_transaction(other)

        holder.rollback()

    with session_factory() as session:
        begin_immediate_transaction(session)
        session.execute(text("INSERT INTO item (id) VALUES (1)"))
        session.commit()


def test_begin_immediate_refuses_a_session_already_in_a_transaction(
    file_engine: Engine,
) -> None:
    session_factory = create_session_factory(file_engine)

    with session_factory() as session:
        session.execute(text("SELECT count(*) FROM item"))

        with pytest.raises(RuntimeError, match="already"):
            begin_immediate_transaction(session)


def test_default_transactions_stay_deferred(file_engine: Engine) -> None:
    session_factory = create_session_factory(file_engine)

    with session_factory() as reader, session_factory() as writer:
        reader.execute(text("SELECT count(*) FROM item"))
        begin_immediate_transaction(writer)
        writer.execute(text("INSERT INTO item (id) VALUES (2)"))
        writer.commit()
        reader.rollback()


# ---------------------------------------------------------------------------
# Write paths: every check runs after BEGIN IMMEDIATE


def test_apply_tool_checks_plan_inside_immediate_transaction(
    pair_environment: tuple[sessionmaker[Session], ApprovedPlan, ApprovedPlan],
) -> None:
    session_factory, block, _ = pair_environment
    engine = session_factory.kw["bind"]
    recorder = StatementRecorder(engine)

    result = mcp_executor(session_factory).execute(
        "apply_approved_decision_plan",
        block.tool_arguments(),
    )

    assert result.success, result.content
    recorder.assert_checked_under_lock("VALIDATION_REQUESTS")
    assert any(
        statement.startswith("UPDATE VALIDATION_REQUESTS SET VERSION")
        and "WHERE VALIDATION_REQUESTS.ID = ? AND VALIDATION_REQUESTS.VERSION = ?"
        in statement
        for statement in recorder.statements
    ), recorder.statements


def test_plan_tool_checks_request_inside_immediate_transaction(
    tmp_path: Path,
) -> None:
    engine = seeded_engine(tmp_path / "plan.db")

    try:
        session_factory = create_session_factory(engine)
        recorder = StatementRecorder(engine)
        result = mcp_executor(session_factory).execute(
            "create_decision_plan",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "BLOCK",
                    }
                ],
            },
        )

        assert result.success, result.content
        recorder.assert_checked_under_lock("VALIDATION_REQUESTS")
    finally:
        engine.dispose()


def _plan_awaiting_approval(
    session_factory: sessionmaker[Session],
) -> tuple[str, str]:
    result = mcp_executor(session_factory).execute(
        "create_decision_plan",
        {
            "message_id": "MSG-0001",
            "request_id": "REQ-0001",
            "decisions": [
                {
                    "indicator_type": "IPV4",
                    "normalized_value": "203.0.113.18",
                    "action": "BLOCK",
                }
            ],
        },
    )
    assert result.success, result.content
    assert result.structured_content is not None

    return (
        str(result.structured_content["plan_id"]),
        str(result.structured_content["payload_hash"]),
    )


def test_cli_approval_is_recorded_under_lock_and_not_while_waiting(
    tmp_path: Path,
) -> None:
    engine = seeded_engine(tmp_path / "cli.db")

    try:
        session_factory = create_session_factory(engine)
        plan_id, _ = _plan_awaiting_approval(session_factory)
        other_writer_ran: list[bool] = []

        def operator_answer(prompt: str) -> str:
            # While the operator reads the plan nobody holds the lock.
            with session_factory() as other:
                begin_immediate_transaction(other)
                other_writer_ran.append(True)
                other.rollback()

            return "APPROVA"

        recorder = StatementRecorder(engine)
        details = run_interactive_approval(
            session_factory=session_factory,
            plan_id=plan_id,
            approval_id="APR-CLI-1",
            operator_id="OP-TEST",
            input_function=operator_answer,
            output_function=lambda text: None,
        )

        assert other_writer_ran == [True]
        assert details.status is PlanApprovalStatus.GRANTED
        recorder.assert_checked_under_lock("DECISION_PLANS")
    finally:
        engine.dispose()


def test_console_decision_is_recorded_under_lock(tmp_path: Path) -> None:
    engine = seeded_engine(tmp_path / "console.db")

    try:
        session_factory = create_session_factory(engine)
        plan_id, payload_hash = _plan_awaiting_approval(session_factory)
        recorder = StatementRecorder(engine)

        operator_app._record_decision(
            data_session_factory=session_factory,
            audit_log=ConsoleAuditLog(
                tmp_path / "operator.jsonl",
                run_id=OPERATOR_CONSOLE_RUN_ID,
            ),
            plan_id=plan_id,
            displayed_hash=payload_hash,
            operator_id="OP-TEST",
            decision="APPROVA",
            decided_at=datetime.now(UTC),
        )

        recorder.assert_checked_under_lock("DECISION_PLANS")

        with session_factory() as session:
            approvals = list(session.query(PlanApproval).all())
            assert [approval.plan_id for approval in approvals] == [plan_id]
    finally:
        engine.dispose()
