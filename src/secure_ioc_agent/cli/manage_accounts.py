"""Human-operated CLI for the local accounts of the web consoles.

The password is never a command-line argument: arguments end up in the
shell history and in the process list. It is asked twice with getpass,
which does not echo what is typed.
"""

import argparse
import getpass
import sys
import warnings
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.account_models import (
    AccountError,
    AccountSummary,
)
from secure_ioc_agent.backend.account_service import (
    create_account,
    disable_account,
    list_accounts,
    unlock_account,
)
from secure_ioc_agent.backend.database import (
    build_database_url,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.display_names import normalize_display_name
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    create_auth_schema,
)
from secure_ioc_agent.backend.password_hashing import (
    MIN_PASSWORD_LENGTH,
    PasswordPolicyError,
)
from secure_ioc_agent.harness.console_text import printable_for_console
from secure_ioc_agent.web.user_messages import user_message

PasswordPrompt = Callable[[str], str]


def prompt_hidden(text: str) -> str:
    """Ask a password without echo; refuse when echo cannot be disabled.

    Without an interactive terminal getpass would fall back to a plain
    read that shows the password: that warning is turned into an error.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)

        try:
            return getpass.getpass(text)
        except getpass.GetPassWarning as exc:
            raise AccountError(
                "La password va digitata in un terminale interattivo"
            ) from exc


def add_account(
    session_factory: sessionmaker[Session],
    user_id: str,
    role: str,
    display_name: str,
    password_prompt: PasswordPrompt | None = None,
    now: datetime | None = None,
) -> AccountSummary:
    """Check the name, ask the password twice and create one account.

    The name is checked first: a wrong name does not cost the user the
    typing of the password.
    """
    if password_prompt is None:
        password_prompt = prompt_hidden

    validated_name = normalize_display_name(display_name)

    first = password_prompt(
        f"Password (almeno {MIN_PASSWORD_LENGTH} caratteri): "
    )
    second = password_prompt("Ripetere la password: ")

    if first != second:
        raise AccountError("Le due password non coincidono")

    with session_factory() as session:
        try:
            summary = create_account(
                session=session,
                user_id=user_id,
                role=role,
                password=first,
                now=now if now is not None else datetime.now(UTC),
                display_name=validated_name,
            )
            session.commit()
        except Exception:
            session.rollback()
            raise

    return summary


def set_account_disabled(
    session_factory: sessionmaker[Session],
    user_id: str,
    now: datetime | None = None,
) -> AccountSummary:
    """Deactivate one account and end its sessions."""
    with session_factory() as session:
        try:
            summary = disable_account(
                session=session,
                user_id=user_id,
                now=now if now is not None else datetime.now(UTC),
            )
            session.commit()
        except Exception:
            session.rollback()
            raise

    return summary


def clear_account_lock(
    session_factory: sessionmaker[Session],
    user_id: str,
) -> AccountSummary:
    """Remove the lock that follows repeated wrong passwords."""
    with session_factory() as session:
        try:
            summary = unlock_account(
                session=session,
                user_id=user_id,
            )
            session.commit()
        except Exception:
            session.rollback()
            raise

    return summary


def format_account_lines(
    accounts: Sequence[AccountSummary],
) -> list[str]:
    """Return one printable line per account, without hash or salt."""
    header = (
        "USER ID              RUOLO     ATTIVO  FALLITI  "
        "BLOCCATO FINO A            ULTIMO ACCESSO             NOME"
    )
    lines = [header]

    for account in accounts:
        lines.append(
            printable_for_console(
                f"{account.user_id:<20} "
                f"{account.role.value:<9} "
                f"{'si' if account.active else 'no':<7} "
                f"{account.failed_attempts:<8} "
                f"{_format_time(account.locked_until):<26} "
                f"{_format_time(account.last_login_at):<26} "
                f"{account.display_name or '-'}"
            )
        )

    return lines


def _format_time(value: datetime | None) -> str:
    """Format one optional timestamp for the account list."""
    if value is None:
        return "-"

    return value.isoformat(timespec="seconds")


def parse_arguments(
    argv: Sequence[str] | None = None,
) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Manage the local accounts of the Secure IOC web consoles."
        )
    )
    parser.add_argument(
        "--auth-database",
        required=True,
        help="Path to the SQLite authentication database file.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    add_parser = commands.add_parser(
        "add",
        help="Create one account; the password is asked interactively.",
    )
    add_parser.add_argument("--user-id", required=True)
    add_parser.add_argument(
        "--name",
        required=True,
        help="Name and surname shown in the consoles and in the signature "
        "of the request emails, for example \"Marta Ferretti\".",
    )
    add_parser.add_argument(
        "--role",
        required=True,
        choices=[role.value for role in AccountRole],
    )

    disable_parser = commands.add_parser(
        "disable",
        help="Deactivate one account and end its sessions.",
    )
    disable_parser.add_argument("--user-id", required=True)

    unlock_parser = commands.add_parser(
        "unlock",
        help="Remove the lock caused by repeated wrong passwords.",
    )
    unlock_parser.add_argument("--user-id", required=True)

    commands.add_parser(
        "list",
        help="List the accounts without hashes.",
    )

    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    """Run one account-management command."""
    arguments = parse_arguments(argv)
    engine = None

    try:
        engine = create_sqlite_engine(
            build_database_url(arguments.auth_database)
        )
        create_auth_schema(engine)
        session_factory = create_session_factory(engine)

        if arguments.command == "add":
            summary = add_account(
                session_factory,
                user_id=arguments.user_id,
                role=arguments.role,
                display_name=arguments.name,
            )
            print(
                printable_for_console(
                    f"Account creato: {summary.user_id} "
                    f"({summary.role.value}), {summary.display_name}"
                )
            )
        elif arguments.command == "disable":
            summary = set_account_disabled(
                session_factory,
                user_id=arguments.user_id,
            )
            print(f"Account disattivato: {summary.user_id}")
        elif arguments.command == "unlock":
            summary = clear_account_lock(
                session_factory,
                user_id=arguments.user_id,
            )
            print(f"Account sbloccato: {summary.user_id}")
        else:
            with session_factory() as session:
                accounts = list_accounts(session)

            for line in format_account_lines(accounts):
                print(line)
    except (
        AccountError,
        PasswordPolicyError,
        TypeError,
        ValueError,
        EOFError,
    ) as exc:
        print(
            f"Errore: {user_message(exc)}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
