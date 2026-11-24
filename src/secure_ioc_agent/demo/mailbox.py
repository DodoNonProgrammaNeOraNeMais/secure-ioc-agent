"""Simulated mailbox: .eml files in a local folder, never sent anywhere.

``outbox/`` holds the requests written to customers, ``inbox/`` the
replies that the system reads like messages arrived from a mail gateway.
Each demonstration database has its own mailbox, a subfolder of the
--mail-dir root named after the database identifier (see
``open_database_mailbox``).
File names and every header are generated here, never taken from an
HTTP request. A file is written under a temporary name and then linked
to its final name, which fails when the name already exists: a message
is never overwritten.

The two folders must stay plain directories inside the mailbox: no
symbolic link, no NTFS junction or other reparse point, checked at start
and again right before every read, write or listing. A file is read only
through a descriptor whose own metadata says it is a regular file with a
single name, so a hard link to a file elsewhere is never shown.
"""

import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import format_datetime, make_msgid
from enum import StrEnum
from pathlib import Path

from secure_ioc_agent.backend.demo_marker import DATABASE_ID_PATTERN
from secure_ioc_agent.backend.request_emails import EmailSigner
from secure_ioc_agent.backend.validation_request_service import (
    CreatedValidationRequest,
)
from secure_ioc_agent.harness.console_text import normalize_line_endings
from secure_ioc_agent.ingestion.defang import defang_ipv4
from secure_ioc_agent.ingestion.indicator import IndicatorType

DEFAULT_MAIL_DIR = Path("data") / "mail"
COMPANY_DOMAIN = "mountainssecurity.example"
COMPANY_SENDER = f"validazioni@{COMPANY_DOMAIN}"
COMPANY_NAME = "mountainsSecurity S.r.l."
MAX_EML_BYTES = 1024 * 1024
# File, inside the mailbox of one database, that names the database.
MAILBOX_OWNER_FILE = "database-id.txt"
_MAX_OWNER_BYTES = 64
MAX_LISTED_FILES = 500
# Upper bound on the directory entries examined for one listing.
MAX_SCANNED_ENTRIES = 20_000
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
)

_FILE_STEM_PATTERN = re.compile(r"^[A-Z]{2,6}-[0-9]{4,10}$")
_FILE_NAME_PATTERN = re.compile(r"^[A-Z]{2,6}-[0-9]{4,10}\.eml$")
_REQUEST_ID_IN_SUBJECT = re.compile(r"\b(REQ-[0-9]{4,10})\b")

# Writing: every defect raises, lines are folded, CRLF as on the wire.
_WRITE_POLICY = policy.SMTP.clone(raise_on_defect=True)
# Reading: the same rules a gateway would apply to a stored message.
_READ_POLICY = policy.default.clone(raise_on_defect=True)

_ACTION_LABELS = {
    "BLOCK": "blocco",
    "REVIEW": "verifica",
}


class MailboxError(ValueError):
    """Raised when a message cannot be written, read or parsed safely."""


class MailFolder(StrEnum):
    """The two folders of the simulated mailbox."""

    OUTBOX = "outbox"
    INBOX = "inbox"


@dataclass(frozen=True, slots=True)
class MailboxEntry:
    """One .eml file listed in a folder."""

    folder: MailFolder
    name: str
    size: int
    modified_at: datetime


@dataclass(frozen=True, slots=True)
class MailboxListing:
    """The newest files of a folder and how many were found in all."""

    entries: tuple[MailboxEntry, ...]
    total_files: int
    scan_truncated: bool


@dataclass(frozen=True, slots=True)
class ParsedEmail:
    """Fields read back from an .eml file."""

    sender: str
    recipients: tuple[str, ...]
    subject: str
    date: str
    message_id: str
    body: str


class SimulatedMailbox:
    """A folder with outbox/ and inbox/, both created when missing."""

    def __init__(self, root: str | Path) -> None:
        # Shown in the pages as given on the command line: the resolved
        # path would reveal the name of the user's folder.
        self._display_root = str(Path(root))
        resolved = Path(root).expanduser().resolve()

        if resolved.exists() and not resolved.is_dir():
            raise MailboxError("Mail folder is not a directory")

        self._root = resolved

        for folder in MailFolder:
            directory = self._root / folder.value

            if not os.path.lexists(directory):
                directory.mkdir(parents=True)

            self._plain_directory(folder)

    @property
    def root(self) -> Path:
        """Return the resolved mailbox folder."""
        return self._root

    @property
    def display_root(self) -> str:
        """Return the mailbox folder as it was given, for display."""
        return self._display_root

    def directory(self, folder: MailFolder) -> Path:
        """Return the path of one folder."""
        return self._root / folder.value

    def _plain_directory(self, folder: MailFolder) -> Path:
        """Return the folder after checking it is still a plain directory.

        Refused: a missing folder, a symbolic link, an NTFS junction or any
        other reparse point, and a path that resolves anywhere else than
        the expected place under the mailbox root.
        """
        directory = self.directory(folder)

        try:
            info = os.lstat(directory)
            resolved = directory.resolve(strict=True)
        except OSError as exc:
            raise MailboxError(
                f"Mail folder {folder.value} is not available"
            ) from exc

        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
            or os.path.normcase(resolved) != os.path.normcase(directory)
        ):
            raise MailboxError(
                f"Mail folder {folder.value} is not a plain directory "
                "inside the mailbox"
            )

        return directory

    def write_new(self, folder: MailFolder, stem: str, data: bytes) -> Path:
        """Write ``stem``.eml atomically; refuse an existing name."""
        if _FILE_STEM_PATTERN.fullmatch(stem) is None:
            raise MailboxError("Invalid server-generated file name")

        if len(data) > MAX_EML_BYTES:
            raise MailboxError("Message exceeds the mailbox size limit")

        directory = self._plain_directory(folder)
        final_path = directory / f"{stem}.eml"

        if os.path.lexists(final_path):
            raise MailboxError(
                f"{folder.value}/{final_path.name} already exists and is "
                "never overwritten"
            )

        temporary_path = directory / f".{stem}.{secrets.token_hex(8)}.part"

        try:
            with temporary_path.open("xb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())

            # A hard link fails when the final name exists, on Windows and
            # POSIX alike: no check-then-rename race, no overwrite.
            os.link(temporary_path, final_path)
        except FileExistsError as exc:
            raise MailboxError(
                f"{folder.value}/{final_path.name} already exists and is "
                "never overwritten"
            ) from exc
        except OSError as exc:
            raise MailboxError(
                f"Cannot write {folder.value}/{final_path.name}"
            ) from exc
        finally:
            temporary_path.unlink(missing_ok=True)

        return final_path

    def discard_written(self, path: Path) -> None:
        """Remove a file written by this process in a failed transaction.

        Only called with the path returned by ``write_new`` in the same
        operation, after the database rollback: the message was never
        delivered and its name must stay free for the next attempt. The
        name itself is removed, never what it might point to.
        """
        folder = next(
            (item for item in MailFolder if path.parent == self.directory(item)),
            None,
        )

        if folder is None or _FILE_NAME_PATTERN.fullmatch(path.name) is None:
            raise MailboxError("Refusing to remove a file outside the mailbox")

        directory = self._plain_directory(folder)
        (directory / path.name).unlink(missing_ok=True)

    def list_folder(self, folder: MailFolder) -> MailboxListing:
        """List the newest files with a server-generated name.

        All the conforming names are collected (up to
        ``MAX_SCANNED_ENTRIES`` entries examined) and ordered by numeric
        ID before the limit is applied: the newest files are always the
        ones shown. Files that are not regular or have more than one name
        are skipped.
        """
        directory = self._plain_directory(folder)
        names: list[str] = []
        scanned = 0
        truncated = False

        with os.scandir(directory) as iterator:
            for item in iterator:
                scanned += 1

                if scanned > MAX_SCANNED_ENTRIES:
                    truncated = True
                    break

                if _FILE_NAME_PATTERN.fullmatch(item.name) is not None:
                    names.append(item.name)

        entries: list[MailboxEntry] = []

        for name in sorted(names, key=_name_order, reverse=True):
            if len(entries) >= MAX_LISTED_FILES:
                break

            # DirEntry.stat does not report the number of names on
            # Windows: lstat does.
            try:
                info = os.lstat(directory / name)
            except OSError:
                continue

            if not _is_single_regular_file(info):
                continue

            entries.append(
                MailboxEntry(
                    folder=folder,
                    name=name,
                    size=info.st_size,
                    modified_at=datetime.fromtimestamp(info.st_mtime, tz=UTC),
                )
            )

        return MailboxListing(
            entries=tuple(entries),
            total_files=len(names),
            scan_truncated=truncated,
        )

    def read(self, folder: MailFolder, name: str) -> bytes:
        """Read one listed file; the name must be a server-generated one."""
        if not isinstance(name, str) or _FILE_NAME_PATTERN.fullmatch(name) is None:
            raise MailboxError("Unknown message")

        path = self._plain_directory(folder) / name

        try:
            link_info = os.lstat(path)
        except OSError as exc:
            raise MailboxError("Unknown message") from exc

        if not _is_single_regular_file(link_info):
            raise MailboxError("Unknown message")

        try:
            descriptor = os.open(path, _OPEN_FLAGS)
        except OSError as exc:
            raise MailboxError("Unknown message") from exc

        with os.fdopen(descriptor, "rb") as handle:
            # Checked on the descriptor used for reading: the file read is
            # the one checked, whatever happens to the name meanwhile.
            info = os.fstat(handle.fileno())

            if not _is_single_regular_file(info) or (
                info.st_dev,
                info.st_ino,
            ) != (link_info.st_dev, link_info.st_ino):
                raise MailboxError("Unknown message")

            if info.st_size > MAX_EML_BYTES:
                raise MailboxError("Message exceeds the mailbox size limit")

            data = handle.read(MAX_EML_BYTES + 1)

        if len(data) > MAX_EML_BYTES:
            raise MailboxError("Message exceeds the mailbox size limit")

        return data


def open_database_mailbox(root: str | Path, database_id: str) -> SimulatedMailbox:
    """Open the mailbox of one demonstration database under ``root``.

    ``root`` is the folder given with --mail-dir; the mailbox of a
    database is the subfolder named after its identifier, with a
    ``MAILBOX_OWNER_FILE`` that repeats the identifier. Refused: a root
    that is itself the mailbox of a database, and a subfolder that is not
    a plain directory or whose owner file names another database.
    """
    if DATABASE_ID_PATTERN.fullmatch(database_id) is None:
        raise MailboxError("Invalid database ID for the mailbox")

    resolved_root = Path(root).expanduser().resolve()

    if resolved_root.exists() and not resolved_root.is_dir():
        raise MailboxError("Mail folder is not a directory")

    if os.path.lexists(resolved_root / MAILBOX_OWNER_FILE):
        raise MailboxError("Mail root is the mailbox of a database")

    folder = resolved_root / database_id

    if not os.path.lexists(folder):
        folder.mkdir(parents=True)
        _write_owner(folder, database_id)

    _require_plain_folder(folder)

    if _read_owner(folder) != database_id:
        raise MailboxError("Mailbox folder belongs to another database")

    return SimulatedMailbox(Path(root) / database_id)


def _require_plain_folder(folder: Path) -> None:
    """Refuse a mailbox folder that is a link, junction or reparse point."""
    try:
        info = os.lstat(folder)
        resolved = folder.resolve(strict=True)
    except OSError as exc:
        raise MailboxError(
            "Mailbox folder of the database is not a plain directory"
        ) from exc

    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
        or os.path.normcase(resolved) != os.path.normcase(folder)
    ):
        raise MailboxError(
            "Mailbox folder of the database is not a plain directory"
        )


def _write_owner(folder: Path, database_id: str) -> None:
    """Create the owner file of a new mailbox; never replace one."""
    try:
        with (folder / MAILBOX_OWNER_FILE).open("x", encoding="ascii") as handle:
            handle.write(database_id + "\n")
    except OSError as exc:
        raise MailboxError("Mailbox owner file cannot be written") from exc


def _read_owner(folder: Path) -> str | None:
    """Return the identifier written in the owner file, if it is valid."""
    path = folder / MAILBOX_OWNER_FILE

    try:
        info = os.lstat(path)
    except OSError:
        return None

    if not _is_single_regular_file(info) or info.st_size > _MAX_OWNER_BYTES:
        return None

    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise MailboxError("Mailbox owner file cannot be read") from exc

    return text if DATABASE_ID_PATTERN.fullmatch(text) else None


def _is_single_regular_file(info: os.stat_result) -> bool:
    """Regular file, not a link or reparse point, with exactly one name."""
    return (
        stat.S_ISREG(info.st_mode)
        and not getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
        and info.st_nlink == 1
    )


def _name_order(name: str) -> tuple[str, int, str]:
    """Order file names by prefix and numeric ID, then by spelling."""
    prefix, _, number = name.removesuffix(".eml").partition("-")

    return prefix, int(number), name


def safe_header_value(value: str) -> str:
    """Refuse header values with line breaks or other control characters."""
    if not isinstance(value, str) or not value:
        raise MailboxError("Header value must be non-empty text")

    if any(not character.isprintable() for character in value):
        raise MailboxError(
            "Header values may not contain line breaks or control characters"
        )

    return value


def request_subject(request_id: str) -> str:
    """Return the subject of the request email."""
    return f"Richiesta di validazione IOC {request_id}"


def reply_subject(request_id: str) -> str:
    """Return the subject of the customer's reply."""
    return f"Re: {request_subject(request_id)}"


def request_id_from_subject(subject: str) -> str | None:
    """Return the request ID cited in a subject, as a gateway would."""
    matches = {str(match) for match in _REQUEST_ID_IN_SUBJECT.findall(subject)}

    if len(matches) != 1:
        return None

    return matches.pop()


def request_email_body(
    created: CreatedValidationRequest,
    signer: EmailSigner,
) -> str:
    """Return the text of the email that asks to validate the IOC.

    The same text is written to the .eml file and stored in the
    database; it is signed by the person who created the request.
    """
    lines = [
        f"Gentile referente di {created.customer_name},",
        "",
        (
            "il nostro servizio di monitoraggio ha individuato gli "
            "indicatori di compromissione (IOC) elencati qui sotto. Vi "
            "chiediamo di indicarci, per ciascuno, se possiamo bloccarlo, "
            "se va inserito tra le eccezioni (con la motivazione) oppure se "
            "preferite attendere una vostra verifica."
        ),
        "",
        f"Riferimento della richiesta: {created.request_id}",
        "",
    ]

    for position, item in enumerate(created.indicators, start=1):
        indicator = item.indicator
        value = str(indicator.value)

        if indicator.indicator_type is IndicatorType.IPV4:
            shown = f"IPv4 {defang_ipv4(value)}"
        else:
            shown = f"SHA-256 {value}"

        action = _ACTION_LABELS[item.proposed_action.value]
        lines.append(f"{position}. {shown}")
        lines.append(f"   azione proposta: {action}")

    # The note on the defanged form is useful only when an address is listed.
    if any(
        item.indicator.indicator_type is IndicatorType.IPV4
        for item in created.indicators
    ):
        lines.append("")
        lines.append(
            "Gli indirizzi IPv4 sono scritti in forma non cliccabile "
            "(con [.] al posto del punto)."
        )

    if created.note is not None:
        lines.extend(["", "Nota dell'analista:", created.note])

    lines.extend(
        [
            "",
            (
                "Rispondete a questa email citando gli indicatori. Senza "
                "una vostra risposta non applichiamo alcuna modifica."
            ),
            "",
            "Cordiali saluti,",
            signer.name,
            signer.title,
            COMPANY_NAME,
        ]
    )

    return "\n".join(lines)


def build_request_email(
    created: CreatedValidationRequest,
    at_time: datetime,
    signer: EmailSigner,
) -> bytes:
    """Compose the email that asks the customer to validate the IOC."""
    return _compose(
        sender=COMPANY_SENDER,
        recipient=created.recipient_email,
        subject=request_subject(created.request_id),
        body=request_email_body(created, signer),
        at_time=at_time,
        message_domain=COMPANY_DOMAIN,
    )


def build_reply_email(
    sender: str,
    request_id: str,
    body: str,
    at_time: datetime,
) -> bytes:
    """Compose the customer's reply as it would reach the gateway."""
    return _compose(
        sender=sender,
        recipient=COMPANY_SENDER,
        subject=reply_subject(request_id),
        body=body,
        at_time=at_time,
        message_domain=sender.rsplit("@", maxsplit=1)[-1],
    )


def parse_email(data: bytes) -> ParsedEmail:
    """Read the fields of a stored message with a strict policy."""
    try:
        message = BytesParser(policy=_READ_POLICY).parsebytes(data)
        from_header = message["From"]
        to_header = message["To"]
        subject_header = message["Subject"]

        if from_header is None or subject_header is None or to_header is None:
            raise MailboxError("Message lacks From, To or Subject")

        senders = from_header.addresses
        recipients = tuple(address.addr_spec for address in to_header.addresses)

        if len(senders) != 1:
            raise MailboxError("Message must have exactly one sender")

        body_part = message.get_body(preferencelist=("plain",))

        if not isinstance(body_part, EmailMessage):
            raise MailboxError("Message has no plain-text body")

        body = body_part.get_content()
    except MailboxError:
        raise
    except (ValueError, LookupError, TypeError, AttributeError) as exc:
        raise MailboxError("Message cannot be parsed") from exc

    if not isinstance(body, str):
        raise MailboxError("Message has no plain-text body")

    return ParsedEmail(
        sender=senders[0].addr_spec,
        recipients=recipients,
        subject=str(subject_header),
        date=str(message["Date"] or ""),
        message_id=str(message["Message-ID"] or ""),
        body=normalize_line_endings(body),
    )


def _compose(
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    at_time: datetime,
    message_domain: str,
) -> bytes:
    if at_time.tzinfo is None:
        raise MailboxError("Server time must be timezone-aware")

    message = EmailMessage(policy=_WRITE_POLICY)

    try:
        message["From"] = safe_header_value(sender)
        message["To"] = safe_header_value(recipient)
        message["Subject"] = safe_header_value(subject)
        message["Date"] = format_datetime(at_time.astimezone(UTC))
        message["Message-ID"] = make_msgid(
            domain=safe_header_value(message_domain)
        )
        message.set_content(body, charset="utf-8", cte="quoted-printable")

        return message.as_bytes()
    except MailboxError:
        raise
    except (ValueError, TypeError, UnicodeError) as exc:
        raise MailboxError("Message cannot be composed safely") from exc
