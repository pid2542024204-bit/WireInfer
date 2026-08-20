"""Bounded terminal, Markdown, and self-contained HTML reports."""

from .common import DEFAULT_LIMITS, ReportLimits
from .html import render_html
from .markdown import render_markdown
from .terminal import render_terminal
from .writer import write_report

__all__ = [
    "DEFAULT_LIMITS",
    "ReportLimits",
    "render_html",
    "render_markdown",
    "render_terminal",
    "write_report",
]
