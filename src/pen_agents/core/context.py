"""Engagement context management using contextvars.

Replaces module-level global variables in tools/shell.py and
tools/evidence_tools.py with context-local storage, enabling:
- Safe concurrent engagements (future)
- Cleaner testing (no global state to mock/reset)
- No import-order sensitivity
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pen_agents.evidence.store import EvidenceStore
    from pen_agents.scope.manager import ScopeManager

# Context variables for the current engagement
scope_manager_var: ContextVar[ScopeManager | None] = ContextVar(
    "scope_manager", default=None
)
evidence_store_var: ContextVar[EvidenceStore | None] = ContextVar(
    "evidence_store", default=None
)
engagement_id_var: ContextVar[str | None] = ContextVar(
    "engagement_id", default=None
)


def set_engagement_context(
    scope_manager: ScopeManager,
    evidence_store: EvidenceStore,
    engagement_id: str,
) -> None:
    """Set all engagement context variables at once."""
    scope_manager_var.set(scope_manager)
    evidence_store_var.set(evidence_store)
    engagement_id_var.set(engagement_id)


def clear_engagement_context() -> None:
    """Clear all engagement context variables."""
    scope_manager_var.set(None)
    evidence_store_var.set(None)
    engagement_id_var.set(None)
