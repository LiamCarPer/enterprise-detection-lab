"""Package-specific exceptions."""

from __future__ import annotations


class EDLError(Exception):
    """Base class for expected CLI errors."""


class LabError(EDLError):
    """Raised when the local lab cannot be reached or bootstrapped."""


class ValidationError(EDLError):
    """Raised when repository artifacts fail validation."""


class IngestError(EDLError):
    """Raised when telemetry cannot be normalized or ingested."""


class DetectionError(EDLError):
    """Raised when a detection cannot be loaded, executed, or measured."""


class AutomationError(EDLError):
    """Raised when an approval-gated playbook cannot run safely."""
