"""Shared pieces of the stdio entrypoints of the MCP servers."""

import argparse


def parse_database_arguments(description: str) -> argparse.Namespace:
    """Parse the --database argument shared by every stdio entrypoint."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )

    return parser.parse_args()
