"""Asking the user for missing input (spec section 5).

Protocol 2026-07-28 has no server-initiated push requests; the SDK's ``Resolve`` markers
work on every protocol revision. Pattern:

* a resolver returns the known value, or :class:`~mcp.server.mcpserver.Elicit` when the
  client supports forms, or :class:`NeedInput` when it does not;
* the tool parameter is annotated ``Annotated[Answer[T], Resolve(resolver)]`` so a decline
  or cancel reaches the tool instead of aborting it;
* :func:`unpack` turns the outcome into a value, a ``need_input`` envelope or a refusal.

Never ask for passwords this way: the MCP spec forbids sensitive data in form mode.
"""

from __future__ import annotations

from typing import Any

from mcp.server.elicitation import AcceptedElicitation, CancelledElicitation, DeclinedElicitation
from mcp.server.mcpserver import Context
from pydantic import BaseModel, Field


class NeedInput(BaseModel):
    """Returned by a resolver when the client cannot show forms: Claude asks in chat instead."""

    fields: dict[str, str] = Field(description="field name -> human description")
    message: str


def supports_form(ctx: Context) -> bool:
    caps = ctx.client_capabilities
    return bool(caps and caps.elicitation and (caps.elicitation.form is not None or caps.elicitation.url is None))


def form_fields(schema: type[BaseModel]) -> dict[str, str]:
    return {name: (f.description or name) for name, f in schema.model_fields.items()}


def unpack(outcome: Any) -> tuple[str, Any]:
    """('value', data) | ('need_input', NeedInput) | ('refused', None)."""
    if isinstance(outcome, DeclinedElicitation | CancelledElicitation):
        return "refused", None
    data = outcome.data if isinstance(outcome, AcceptedElicitation) else outcome
    if isinstance(data, NeedInput):
        return "need_input", data
    return "value", data
