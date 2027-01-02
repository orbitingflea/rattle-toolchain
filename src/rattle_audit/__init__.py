"""Minimal soundness and trust-boundary audit CLI for Rattle workspaces."""

from rattle_audit.audit import (
    AllowRule,
    AuditReport,
    Finding,
    audit_paths,
    parse_allow_spec,
)

__all__ = ["AllowRule", "AuditReport", "Finding", "audit_paths", "parse_allow_spec"]
