"""Telemetry provider abstraction.

The package exposes a single ``TelemetryProvider`` protocol that all concrete
providers must satisfy, plus the ``FixtureProvider`` re-export so callers that
only need fixture mode do not have to import from ``roottrace.tools``.
"""

from __future__ import annotations

from roottrace.providers._protocol import TelemetryProvider
from roottrace.providers._fixture import FixtureProvider
from roottrace.providers._real import RealTelemetryProvider

__all__ = [
    "FixtureProvider",
    "RealTelemetryProvider",
    "TelemetryProvider",
]
