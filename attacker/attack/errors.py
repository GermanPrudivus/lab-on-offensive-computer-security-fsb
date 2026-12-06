"""Exception types shared by the attack package."""

from __future__ import annotations


class AttackError(Exception):
    """Base error for the attack run."""


class ConfigError(AttackError):
    """Configuration is missing, malformed, or unsafe."""


class PreflightError(AttackError):
    """Preflight validation failed; no network mutation may follow."""


class LockError(AttackError):
    """Another attack run owns the single-instance lock."""


class MutationAttempted(AttackError):
    """A dry run tried to change host state. This is a programming error."""


class DependencyError(AttackError):
    """A required runtime dependency is unavailable."""


class WorkerError(AttackError):
    """A supervised worker failed."""
