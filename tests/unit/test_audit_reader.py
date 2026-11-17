import json
from pathlib import Path

import pytest

from secure_ioc_agent.web import audit_reader
from secure_ioc_agent.web.audit_reader import (
    AuditDirectoryReader,
    read_regular_file,
)


class CountingReader:
    """File reader that records every file it reads."""

    def __init__(self) -> None:
        self.reads: list[str] = []

    def __call__(self, path: Path) -> bytes:
        self.reads.append(path.name)
        return read_regular_file(path)


def event_line(run_id: str, event: str, step: int = 0) -> str:
    return json.dumps(
        {
            "run_id": run_id,
            "event": event,
            "step": step,
            "timestamp": "2026-11-16T17:00:00+00:00",
            "details": {},
        }
    )


def write_file(directory: Path, name: str, run_id: str, events: int) -> Path:
    path = directory / name
    path.write_text(
        "".join(
            event_line(run_id, "TOOL_RESULT", step) + "\n"
            for step in range(events)
        ),
        encoding="ascii",
        newline="\n",
    )
    return path


def test_unchanged_files_are_not_read_again(tmp_path: Path) -> None:
    for number in range(5):
        write_file(tmp_path, f"run-{number}.jsonl", f"RUN-{number}", 3)
    counter = CountingReader()
    reader = AuditDirectoryReader(tmp_path, read_file=counter)

    first = reader.index()
    reads_after_first = len(counter.reads)
    second = reader.index()

    assert reads_after_first == 5
    assert len(counter.reads) == 5
    assert set(first.runs) == set(second.runs) == {
        f"RUN-{number}" for number in range(5)
    }


def test_only_the_changed_file_is_read_again(tmp_path: Path) -> None:
    for number in range(4):
        write_file(tmp_path, f"run-{number}.jsonl", f"RUN-{number}", 2)
    counter = CountingReader()
    reader = AuditDirectoryReader(tmp_path, read_file=counter)
    reader.index()
    counter.reads.clear()

    with (tmp_path / "run-2.jsonl").open("a", encoding="ascii") as handle:
        handle.write(event_line("RUN-2", "RUN_COMPLETED", 9) + "\n")

    index = reader.index()

    assert counter.reads == ["run-2.jsonl"]
    assert len(index.runs["RUN-2"]) == 3


def test_files_no_longer_listed_leave_the_index(tmp_path: Path) -> None:
    write_file(tmp_path, "keep.jsonl", "RUN-KEEP", 1)
    gone = write_file(tmp_path, "gone.jsonl", "RUN-GONE", 1)
    reader = AuditDirectoryReader(tmp_path)
    assert "RUN-GONE" in reader.index().runs

    # A name without the .jsonl suffix is not an audit file any more.
    gone.rename(tmp_path / "gone.txt")

    assert set(reader.index().runs) == {"RUN-KEEP"}


def test_each_refresh_reads_at_most_the_byte_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sizes = [
        write_file(tmp_path, f"run-{number}.jsonl", f"RUN-{number}", 20)
        .stat()
        .st_size
        for number in range(10)
    ]
    budget = sizes[0] * 3
    monkeypatch.setattr(audit_reader, "MAX_BYTES_READ_PER_REFRESH", budget)
    counter = CountingReader()
    reader = AuditDirectoryReader(tmp_path, read_file=counter)

    first = reader.index()

    assert len(counter.reads) == 3
    assert len(first.runs) == 3
    assert first.deferred_files == 7

    refreshes = 1
    index = first

    while index.deferred_files:
        before = len(counter.reads)
        index = reader.index()
        refreshes += 1
        assert len(counter.reads) - before <= 3

    assert len(index.runs) == 10
    assert refreshes == 4
    assert len(counter.reads) == 10


def test_total_indexed_bytes_are_bounded_and_reported(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    size = write_file(tmp_path, "run-0.jsonl", "RUN-0", 20).stat().st_size
    for number in range(1, 6):
        write_file(tmp_path, f"run-{number}.jsonl", f"RUN-{number}", 20)
    monkeypatch.setattr(audit_reader, "MAX_INDEXED_BYTES", size * 2)

    index = AuditDirectoryReader(tmp_path).index()

    assert len(index.runs) == 2
    assert index.skipped_files == 4


def test_download_reads_only_the_files_of_the_run(tmp_path: Path) -> None:
    write_file(tmp_path, "one.jsonl", "RUN-ONE", 2)
    write_file(tmp_path, "two.jsonl", "RUN-TWO", 2)
    counter = CountingReader()
    reader = AuditDirectoryReader(tmp_path, read_file=counter)
    index = reader.index()
    counter.reads.clear()

    content = reader.run_lines(index, "RUN-TWO")

    assert counter.reads == ["two.jsonl"]
    assert content == (tmp_path / "two.jsonl").read_bytes()


def test_records_keep_their_source_file(tmp_path: Path) -> None:
    write_file(tmp_path, "a.jsonl", "RUN-SPLIT", 1)
    write_file(tmp_path, "b.jsonl", "RUN-SPLIT", 2)
    write_file(tmp_path, "c.jsonl", "RUN-ALONE", 1)

    index = AuditDirectoryReader(tmp_path).index()
    split = index.summary("RUN-SPLIT")

    assert [record.source_file for record in index.runs["RUN-SPLIT"]] == [
        "a.jsonl",
        "b.jsonl",
        "b.jsonl",
    ]
    assert split.source_files == ("a.jsonl", "b.jsonl")
    assert split.spans_several_files
    assert not index.summary("RUN-ALONE").spans_several_files


@pytest.mark.parametrize(
    ("run_id", "own_file"),
    [
        ("CONSOLE-OPERATOR", "console-operator.jsonl"),
        ("CONSOLE-ANALYST", "console-analyst.jsonl"),
    ],
)
def test_console_events_count_only_from_the_console_file(
    tmp_path: Path,
    run_id: str,
    own_file: str,
) -> None:
    (tmp_path / own_file).write_text(
        event_line(run_id, "LOGIN_SUCCEEDED") + "\n",
        encoding="ascii",
    )
    (tmp_path / "falso.jsonl").write_text(
        event_line(run_id, "PLAN_DECISION_RECORDED") + "\n",
        encoding="ascii",
    )
    reader = AuditDirectoryReader(tmp_path)

    index = reader.index()

    assert [record.event for record in index.runs[run_id]] == [
        "LOGIN_SUCCEEDED"
    ]
    assert index.misplaced_events == 1
    assert b"PLAN_DECISION_RECORDED" not in reader.run_lines(index, run_id)


def test_records_keep_their_line_number(tmp_path: Path) -> None:
    (tmp_path / "console-operator.jsonl").write_text(
        event_line("CONSOLE-OPERATOR", "LOGIN_SUCCEEDED")
        + "\n\nnon json\n"
        + event_line("CONSOLE-OPERATOR", "LOGOUT")
        + "\n",
        encoding="utf-8",
    )

    records = AuditDirectoryReader(tmp_path).index().runs["CONSOLE-OPERATOR"]

    assert [(record.event, record.line_number) for record in records] == [
        ("LOGIN_SUCCEEDED", 1),
        ("LOGOUT", 4),
    ]
    assert {record.step for record in records} == {0}


def test_file_contains_run_id(tmp_path: Path) -> None:
    path = tmp_path / "agent.jsonl"

    assert audit_reader.file_contains_run_id(path, "RUN-1") is False

    path.write_text(
        "riga non valida\n" + event_line("RUN-1", "RUN_STARTED") + "\n",
        encoding="utf-8",
    )

    assert audit_reader.file_contains_run_id(path, "RUN-1") is True
    assert audit_reader.file_contains_run_id(path, "RUN-2") is False
    assert audit_reader.file_contains_run_id(path, "run-1") is False


def test_file_contains_run_id_refuses_files_it_cannot_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_reader, "MAX_LOG_FILE_BYTES", 64)
    large = tmp_path / "large.jsonl"
    large.write_text(event_line("RUN-2", "RUN_STARTED") * 3, encoding="utf-8")

    with pytest.raises(audit_reader.AuditFileError):
        audit_reader.file_contains_run_id(large, "RUN-1")

    with pytest.raises(audit_reader.AuditFileError):
        audit_reader.file_contains_run_id(tmp_path, "RUN-1")
