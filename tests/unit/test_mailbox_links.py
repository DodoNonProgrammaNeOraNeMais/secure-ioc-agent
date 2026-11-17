"""Mailbox folders and files that point elsewhere (RT-20261118-02).

F-02: a junction in place of inbox/ or outbox/ is refused at start and
before every use. F-03: a hard link to a file outside the mailbox is
never read nor listed. F-05: the listing keeps the newest files, ordered
by numeric ID, whatever the number of files.
"""

import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from secure_ioc_agent.demo.mailbox import (
    MAX_LISTED_FILES,
    MailboxError,
    MailFolder,
    SimulatedMailbox,
    build_reply_email,
)

windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="NTFS junctions exist only on Windows"
)
AT_TIME = datetime(2026, 11, 18, 9, 0, tzinfo=UTC)


def _junction(target: Path, link: Path) -> None:
    import _winapi  # Windows only

    _winapi.CreateJunction(str(target), str(link))


def _reply() -> bytes:
    return build_reply_email(
        sender="security@resegoneretail.example",
        request_id="REQ-0004",
        body="203[.]0[.]113[.]99 bloccatelo.",
        at_time=AT_TIME,
    )


@windows_only
def test_junction_in_place_of_inbox_is_refused_at_start(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "mail"
    root.mkdir()
    _junction(outside, root / "inbox")

    with pytest.raises(MailboxError, match="inbox is not a plain directory"):
        SimulatedMailbox(root)


@windows_only
def test_junction_swapped_in_after_start_is_refused_before_use(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "MSG-0001.eml").write_bytes(_reply())
    root = tmp_path / "mail"
    mailbox = SimulatedMailbox(root)
    os.rename(root / "inbox", tmp_path / "inbox-moved")
    _junction(outside, root / "inbox")

    with pytest.raises(MailboxError, match="not a plain directory"):
        mailbox.write_new(MailFolder.INBOX, "MSG-0002", _reply())

    with pytest.raises(MailboxError, match="not a plain directory"):
        mailbox.read(MailFolder.INBOX, "MSG-0001.eml")

    with pytest.raises(MailboxError, match="not a plain directory"):
        mailbox.list_folder(MailFolder.INBOX)

    assert sorted(item.name for item in outside.iterdir()) == ["MSG-0001.eml"]


def test_hard_link_to_an_outside_file_is_neither_read_nor_listed(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.eml"
    outside.write_bytes(_reply())
    mailbox = SimulatedMailbox(tmp_path / "mail")
    os.link(outside, mailbox.directory(MailFolder.INBOX) / "MSG-0099.eml")

    with pytest.raises(MailboxError, match="Unknown message"):
        mailbox.read(MailFolder.INBOX, "MSG-0099.eml")

    assert mailbox.list_folder(MailFolder.INBOX).entries == ()


def test_file_written_by_the_server_has_one_name_and_is_readable(
    tmp_path: Path,
) -> None:
    mailbox = SimulatedMailbox(tmp_path / "mail")
    data = _reply()
    path = mailbox.write_new(MailFolder.INBOX, "MSG-0001", data)

    assert os.stat(path).st_nlink == 1
    assert mailbox.read(MailFolder.INBOX, "MSG-0001.eml") == data
    assert [entry.name for entry in mailbox.list_folder(MailFolder.INBOX).entries] == [
        "MSG-0001.eml"
    ]


def test_listing_keeps_the_newest_files_beyond_the_limit(tmp_path: Path) -> None:
    mailbox = SimulatedMailbox(tmp_path / "mail")
    outbox = mailbox.directory(MailFolder.OUTBOX)

    for number in range(1, MAX_LISTED_FILES + 2):
        (outbox / f"REQ-{number:04d}.eml").write_bytes(b"x")

    listing = mailbox.list_folder(MailFolder.OUTBOX)

    assert listing.entries[0].name == "REQ-0501.eml"
    assert len(listing.entries) == MAX_LISTED_FILES
    assert listing.entries[-1].name == "REQ-0002.eml"
    assert listing.total_files == MAX_LISTED_FILES + 1
    assert listing.scan_truncated is False


def test_listing_orders_by_numeric_id_not_by_spelling(tmp_path: Path) -> None:
    mailbox = SimulatedMailbox(tmp_path / "mail")
    outbox = mailbox.directory(MailFolder.OUTBOX)

    for name in ("REQ-9999.eml", "REQ-10000.eml", "REQ-0010.eml"):
        (outbox / name).write_bytes(b"x")

    assert [entry.name for entry in mailbox.list_folder(MailFolder.OUTBOX).entries] == [
        "REQ-10000.eml",
        "REQ-9999.eml",
        "REQ-0010.eml",
    ]


def test_display_root_is_the_path_as_given(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    mailbox = SimulatedMailbox(Path("data") / "mail")

    assert mailbox.display_root == str(Path("data") / "mail")
    assert mailbox.root.is_absolute()
    assert str(tmp_path) not in mailbox.display_root
