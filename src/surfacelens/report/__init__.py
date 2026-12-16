"""Report renderers: console, JSON, Markdown, HTML and SARIF."""

from __future__ import annotations

from collections.abc import Callable

from ..models import ScanResult
from .console import render_console
from .html import render_html
from .machine import render_json, render_sarif
from .markdown import render_markdown

RENDERERS: dict[str, Callable[[list[ScanResult]], str]] = {
    "console": render_console,
    "json": render_json,
    "md": render_markdown,
    "html": render_html,
    "sarif": render_sarif,
}
