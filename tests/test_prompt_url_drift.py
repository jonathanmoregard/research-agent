"""Every URL the model is shown must be one it may fetch.

The provenance gate refuses any URL the model constructed, so every `https://`
literal in model-facing text (the markdown prompts, `DEPTH_GUIDANCE`, the
shims' tool descriptions and schemas) is checked against an empty ledger: these
URLs are entry points, reachable before any search. The shims' code constants
are endpoints called host-side and are not collected. A URL not meant to be
opened goes in `DOC_ONLY_URLS` with a reason.

`DOC_ONLY_URLS` lives here, not in scraper/urlpolicy.py: it grants nothing, and
next to `SHOP_TEMPLATES` and `FIXED_URLS` it would look like a third allowlist.
"""
from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest

from scraper.urlpolicy import Ledger, check

REPO = Path(__file__).resolve().parent.parent

# A URL literal in prose: it stops at whitespace, quotes, brackets and sentence
# punctuation. `<name>` and `{name}` placeholders are part of the URL, so
# "https://host/<slug>" is not collected as the bare entry point "https://host/".
_URL_RE = re.compile(r"https://(?:<[A-Za-z_]+>|\{[A-Za-z_]+\}|[^\s\"'`<>{}\\)\]])+")
_TRAILING = ".,;:!?"
_PLACEHOLDER = re.compile(r"<[A-Za-z_]+>|\{[A-Za-z_]+\}")

SHIMS = ("exa_shim", "tavily_shim", "render_shim", "trademark_shim",
         "bolagsverket_shim", "prv_shim", "shopping_shim")

# Never opened by the model. Each entry needs a reason.
DOC_ONLY_URLS: dict[str, str] = {
    # Provider API bases named so the model knows whose index it is searching.
    # The model never fetches them: the shim calls them through the broker.
    "https://api.exa.ai": "Exa API base, named for provenance; called by the shim",
    "https://api.tavily.com": "Tavily API base, named for provenance; called by the shim",
    "https://www.tradera.com": "Tradera site root, named as the marketplace, not a fetch target",
    # Bulk data sources fetched to /tool-cache by their own shim, not rendered.
    "https://vardefulla-datamangder.bolagsverket.se/bolagsverket/bolagsverket_bulkfil.zip":
        "Bolagsverket bulk zip, fetched by bolagsverket_shim to /tool-cache (§0.2)",
    # Shapes, not URLs.
    "https://www.sellpy.se/item/…": "illustrative item-URL shape; carries a literal ellipsis",
    # A base the model joins item paths onto, never opens alone; the joined item
    # URL is what gets ledgered (test_clas_ohlson_json_render_ledgers_the_joined_item_url).
    "https://www.clasohlson.com/se": "relative_base for joining item paths, not a fetch target",
}


def _model_facing_text() -> dict[str, str]:
    """Source name -> text the model reads."""
    out: dict[str, str] = {}
    for rel in ("agent/CLAUDE.md", "agent/AGENTS.md"):
        path = REPO / rel
        if path.exists():
            out[rel] = path.read_text()

    sys.path.insert(0, str(REPO))
    try:
        server = importlib.import_module("mcp_server.server")
        out["DEPTH_GUIDANCE"] = "\n".join(str(v) for v in server.DEPTH_GUIDANCE.values())
    finally:
        sys.path.remove(str(REPO))

    shim_dir = REPO / "agent" / "shims"
    sys.path.insert(0, str(shim_dir))
    try:
        for name in SHIMS:
            mod = importlib.import_module(name)
            tools = getattr(mod, "TOOLS", [])
            chunks = []
            for tool in tools:
                chunks.append(str(tool.get("description", "")))
                chunks.append(str(tool.get("inputSchema", "")))
            out[f"{name}.TOOLS"] = "\n".join(chunks)
    finally:
        sys.path.remove(str(shim_dir))
    return out


def _candidates() -> list[tuple[str, str]]:
    """(source, url) for every model-facing URL literal, placeholders filled."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for source, text in _model_facing_text().items():
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(_TRAILING)
            # Where a placeholder sits decides what the literal is. In the path or host it
            # is the shape of a URL the model is handed (an item link in a result list),
            # reachable only through the ledger, so it is skipped. In the query it is a
            # parameter of an entry point the model builds (`...?q=<query>`), which must
            # stay fetchable, so it is filled in and checked.
            head, sep, query = url.partition("?")
            if _PLACEHOLDER.search(head):
                continue
            if sep:
                url = head + sep + _PLACEHOLDER.sub("test", query)
            # A template written as its bare prefix ("...?q="): an empty free
            # parameter is refused by design, so fill it as the model would.
            if url.endswith("="):
                url += "test"
            key = (source, url)
            if key not in seen:
                seen.add(key)
                found.append(key)
    return found


def test_model_facing_text_was_collected():
    """Guard the guard: a refactor that empties the corpus must fail, not pass."""
    sources = _model_facing_text()
    assert "DEPTH_GUIDANCE" in sources and sources["DEPTH_GUIDANCE"].strip()
    assert any(k.endswith(".TOOLS") and sources[k].strip() for k in sources)
    assert len(_candidates()) >= 15, "URL corpus suspiciously small; is _URL_RE still right?"


@pytest.mark.parametrize("source,url", _candidates(), ids=lambda v: v[:60])
def test_every_url_the_model_is_shown_is_fetchable(source, url):
    if url in DOC_ONLY_URLS:
        pytest.skip(f"doc-only: {DOC_ONLY_URLS[url]}")
    verdict = check(url, Ledger())
    assert verdict.allowed, (
        f"{source} shows the model {url!r}, but the gate refuses it "
        f"({verdict.code}: {verdict.reason}). Either add it to urlpolicy "
        f"(SHOP_TEMPLATES or FIXED_URLS) so the documented workflow works, or "
        f"stop showing it to the model, or exempt it in DOC_ONLY_URLS with a reason."
    )
