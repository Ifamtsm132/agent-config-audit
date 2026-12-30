"""Agent Config Audit: static security scanner for AI-agent and MCP configs."""

from .scanner import Finding, scan_path, scan_text

__all__ = ["Finding", "scan_path", "scan_text"]
__version__ = "0.1.0"
