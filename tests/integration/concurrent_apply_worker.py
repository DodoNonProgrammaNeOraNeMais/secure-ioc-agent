"""Worker process for the concurrent application test.

Run as a script by test_plan_application_concurrency.py: it behaves like
a second agent run with its own apply MCP server on the same database
file. Each line read from stdin is a JSON object with the database path,
the plan to apply and a start instant; the worker waits for that instant,
applies the plan through the MCP tool and prints one JSON result line.
"""

import json
import sys
import time

from concurrency_helpers import ApprovedPlan, mcp_executor

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.mcp_server.read_stdio import build_database_url


def main() -> None:
    for line in sys.stdin:
        job = json.loads(line)
        engine = create_sqlite_engine(build_database_url(job["database"]))

        try:
            executor = mcp_executor(create_session_factory(engine))
            plan = ApprovedPlan(**job["plan"])

            while time.time() < job["start"]:
                time.sleep(0.0005)

            result = executor.execute(
                "apply_approved_decision_plan",
                plan.tool_arguments(),
            )
        finally:
            engine.dispose()

        print(
            json.dumps({"success": result.success, "content": result.content}),
            flush=True,
        )


if __name__ == "__main__":
    main()
