"""Honeytool: active deception for AI agents.

We fight tool poisoning with poisoned tools of our own.
"""

from .core import CanaryMint, Event, HoneytoolServer, Session, Tool

__all__ = ["CanaryMint", "Event", "HoneytoolServer", "Session", "Tool"]
__version__ = "0.2.0"
