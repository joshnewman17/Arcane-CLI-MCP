"""MCP Apps views (self-contained HTML pages, no build step).

Each view is ``ui/<name>.html`` with two markers, ``<style>/*@shared-css*/</style>`` and
``<script>/*@shared-js*/</script>``. ``load_view`` inlines ``_shared.css`` / ``_shared.js`` into them
so the served resource is one self-contained document (the resource declares no CSP domains).
"""

from __future__ import annotations

from functools import cache
from importlib import resources

CSS_MARKER = "/*@shared-css*/"
JS_MARKER = "/*@shared-js*/"


def _read(name: str) -> str:
    return resources.files(__package__).joinpath(name).read_text(encoding="utf-8")


def inline_shared(html: str, css: str, js: str) -> str:
    """Replace each shared marker in ``html`` exactly once; a missing or repeated marker is an error."""
    for marker, content in ((CSS_MARKER, css), (JS_MARKER, js)):
        if html.count(marker) != 1:
            raise ValueError(f"view must contain {marker} exactly once (found {html.count(marker)})")
        html = html.replace(marker, content)
    return html


@cache
def load_view(name: str) -> str:
    """The complete HTML of the view ``name`` (e.g. ``"status_board"``)."""
    return inline_shared(_read(f"{name}.html"), _read("_shared.css"), _read("_shared.js"))
