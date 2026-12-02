"""LeakSweep: find leaked secrets in a folder and its git history."""

from .scanner import scan

__all__ = ["scan"]
__version__ = "0.1.0"
