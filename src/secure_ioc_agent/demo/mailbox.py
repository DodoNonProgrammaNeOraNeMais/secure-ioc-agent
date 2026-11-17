"""Simulated mailbox: .eml files in a local folder, never sent anywhere.

``outbox/`` holds the requests written to customers, ``inbox/`` the
replies that the system reads like messages arrived from a mail gateway.
File names and every header are generated here, never taken from an
HTTP request. A file is written under a temporary name and then linked
to its final name, which fails when the name already exists: a message
is never overwritten.
"""

import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import format_datetime, make_msgid
from enum import StrEnum
from pathlib import Path

from secure_ioc_agent.backend.validation_request_service import (
    CreatedValidationRequest,
)
from secure_ioc_agent.ingestion.defang import defang_ipv4
from secure_ioc_agent.ingestion.indicator import IndicatorType

DEFAULT_MAIL_DIR = Path("data") / "mail"
COMPANY_SENDER = "validazioni@mountainssecurity.example"
COMPANY_NAME = "mountainsSecurity S.r.l."
MAX_EML_BYTES = 1024 * 1024
MAX_LISTED_FILES = 500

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
        resolved = Path(root).expanduser().resolve()

        if resolved.exists() and not resolved.is_dir():
            raise MailboxError("Mail folder is not a directory")

        self._root = resolved

        for folder in MailFolder:
            directory = self._root / folder.value
            directory.mkdir(parents=True, exist_ok=True)

            if directory.is_symlink() or not directory.is_dir():
                raise MailboxError(
                    f"Mail folder {folder.value} is not a plain directory"
                )

    @property
    def root(self) -> Path:
        """Return the resolved mailbox folder."""
        return self._root

    def directory(self, folder: MailFolder) -> Path:
        """Return the path of one folder."""
        return self._root / folder.value

    def write_new(self, folder: MailFolder, stem: str, data: bytes) -> Path:
        """Write ``stem``.eml atomically; refuse an existing name."""
        if _FILE_STEM_PATTERN.fullmatch(stem) is None:
            raise MailboxError("Invalid server-generated file name")

        if len(data) > MAX_EML_BYTES:
            raise MailboxError("Message exceeds the mailbox size limit")

        directory = self.directory(folder)
        final_path = directory / f"{stem}.eml"

        if final_path.exists():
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
        delivered and its name must stay free for the next attempt.
        """
        resolved = path.resolve()

        if resolved.parent not in {
            self.directory(folder) for folder in MailFolder
        } or _FILE_NAME_PATTERN.fullmatch(resolved.name) is None:
            raise MailboxError("Refusing to remove a file outside the mailbox")

        resolved.unlink(missing_ok=True)

    def list_folder(self, folder: MailFolder) -> list[MailboxEntry]:
        """List the .eml files with a server-generated name, newest first."""
        entries: list[MailboxEntry] = []

        with os.scandir(self.directory(folder)) as iterator:
            for item in iterator:
                if (
                    _FILE_NAME_PATTERN.fullmatch(item.name) is None
                    or not item.is_file(follow_symlinks=False)
                ):
                    continue

                stat = item.stat(follow_symlinks=False)
                entries.append(
                    MailboxEntry(
                        folder=folder,
                        name=item.name,
                        size=stat.st_size,
                        modified_at=datetime.fromtimestamp(
                            stat.st_mtime, tz=UTC
                        ),
                    )
                )

                if len(entries) >= MAX_LISTED_FILES:
                    break

        entries.sort(key=lambda entry: entry.name, reverse=True)
        return entries

    def read(self, folder: MailFolder, name: str) -> bytes:
        """Read one listed file; the name must be a server-generated one."""
        if not isinstance(name, str) or _FILE_NAME_PATTERN.fullmatch(name) is None:
            raise MailboxError("Unknown message")

        path = self.directory(folder) / name

        if path.is_symlink() or not path.is_file():
            raise MailboxError("Unknown message")

        if path.stat().st_size > MAX_EML_BYTES:
            raise MailboxError("Message exceeds the mailbox size limit")

        return path.read_bytes()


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


def build_request_email(
    created: CreatedValidationRequest,
    at_time: datetime,
) -> bytes:
    """Compose the email that asks the customer to validate the IOC."""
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
            "Servizio validazione IOC",
            COMPANY_NAME,
        ]
    )

    return _compose(
        sender=COMPANY_SENDER,
        recipient=created.recipient_email,
        subject=request_subject(created.request_id),
        body="\n".join(lines),
        at_time=at_time,
        message_domain="mountainssecurity.example",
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
        body=body.replace("\r\n", "\n"),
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
