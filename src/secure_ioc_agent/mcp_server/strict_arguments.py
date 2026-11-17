"""Refuse MCP tool arguments that the tool signature does not declare.

The MCP SDK builds a Pydantic model from each tool function and, by
default, silently drops unknown top-level arguments. A model could then
pass a field such as plan_id and believe that the server used it. Each
tool's argument model is replaced with a subclass that forbids extra
fields: the call fails with the same validation error already returned
for unknown fields inside nested objects ("Extra inputs are not
permitted"). The published input schema says so too.
"""

from mcp.server import MCPServer
from pydantic import ConfigDict


def forbid_extra_tool_arguments(server: MCPServer) -> None:
    """Make every tool registered on the server refuse unknown arguments.

    Call it after the last tool registration. The test suite calls every
    tool with an unknown argument, so a change in the SDK internals used
    here is detected there.
    """
    # The SDK offers no public accessor for the registered Tool objects;
    # FuncMetadata documents that arg_model is read at every call.
    for tool in server._tool_manager.list_tools():
        arg_model = tool.fn_metadata.arg_model

        if arg_model.model_config.get("extra") != "forbid":
            strict_config = ConfigDict(**arg_model.model_config)
            strict_config["extra"] = "forbid"
            strict_model = type(
                f"{arg_model.__name__}Strict",
                (arg_model,),
                {
                    "__module__": arg_model.__module__,
                    "model_config": strict_config,
                },
            )
            tool.fn_metadata.arg_model = strict_model

        tool.parameters["additionalProperties"] = False
