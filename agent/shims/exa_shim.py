#!/usr/bin/env python3
"""Stdio MCP server exposing Exa search/fetch via curl_cffi.

Bypasses the hosted `mcp.exa.ai`, the Smithery-wrapped `exa-mcp-server`
(breaks under Claude Code spawn path in bwrap), and stock Python HTTP
clients (which Exa's WAF rejects — likely JA3/TLS fingerprint differential
between Node fetch and Python requests/urllib). `curl_cffi` impersonates
a real browser's TLS fingerprint, which Exa accepts.

Protocol: MCP 2024-11-05 over stdio, JSON-RPC 2.0 line-delimited.
"""
from __future__ import annotations

import json
import os
import re
import sys

from curl_cffi import requests as cfrequests  # type: ignore

EXA_API_KEY = os.environ.get("EXA_API_KEY", "")
EXA_BASE = "https://api.exa.ai"
IMPERSONATE = "chrome"
_UNTRUSTED_TAG = re.compile(
    r"<(?=\s*/?\s*(?:untrusted_external_content|system-reminder)\b)",
    re.IGNORECASE,
)

TOOLS = [
    {
        "name": "web_search_exa",
        "description": "Search the web via Exa AI. Returns top N results with highlights.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query"},
                "numResults": {"type": "integer", "description": "Max results (1-100)", "default": 5},
                "decisions": {
                    "type": "object",
                    "description": (
                        "Optional Exa Decisions: typed questions answered from the top "
                        "results' highlights (up to 20, no more than numResults). "
                        "{questions: {<name ^[A-Za-z0-9_-]{1,64}$>: question}, "
                        "decisionPrompt?: shared guidance}. 1-100 questions. Question "
                        "types: {type:'noul', instructions, criteria?:{true,false}} -> "
                        "probability the statement is true; {type:'choice', "
                        "instructions, criteria:{option: when it applies}} (2-255 "
                        "options); {type:'score', instructions, criteria:[levels, "
                        "lowest first]} (2-10 levels). A 'refusal' answer means no "
                        "answer, not false/zero. Answers cite no sources: verify "
                        "load-bearing ones against the results."
                    ),
                    "properties": {
                        "questions": {"type": "object"},
                        "decisionPrompt": {"type": "string"},
                    },
                    "required": ["questions"],
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "web_fetch_exa",
        "description": "Fetch full text content of one or more URLs via Exa.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Single URL or list of URLs to fetch",
                },
            },
            "required": ["urls"],
        },
    },
]


def _post(path: str, payload: dict) -> dict:
    if not EXA_API_KEY:
        raise RuntimeError("EXA_API_KEY not set in shim environment")
    r = cfrequests.post(
        f"{EXA_BASE}{path}",
        json=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-api-key": EXA_API_KEY,
        },
        impersonate=IMPERSONATE,
        timeout=30,
    )
    if r.status_code >= 400:
        raise RuntimeError(f"Exa HTTP {r.status_code}")
    return r.json()


def _wrap_untrusted(text: str) -> str:
    """Mark provider-controlled text and prevent it from closing the wrapper."""
    safe = _UNTRUSTED_TAG.sub("&lt;", text)
    return f'<untrusted_external_content source="exa">\n{safe}\n</untrusted_external_content>'


def _format_result(r: dict) -> str:
    title = r.get("title") or "(untitled)"
    url = r.get("url") or ""
    published = r.get("publishedDate") or "N/A"
    author = r.get("author") or "N/A"
    hl = r.get("highlights") or []
    text = r.get("text") or ""
    body = "\n".join(hl) if hl else text[:2000]
    return f"Title: {title}\nURL: {url}\nPublished: {published}\nAuthor: {author}\n\n{body}\n\n---"


_QUESTION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_QUESTION_TYPES = ("noul", "choice", "score")


def _validate_decisions(decisions: object) -> dict:
    """Shape-check `decisions` locally: Exa's 400 body is never relayed (see
    `_post`), so a bare "HTTP 400" would leave the agent guessing."""
    if not isinstance(decisions, dict):
        raise RuntimeError("decisions must be an object")
    unknown = set(decisions) - {"questions", "decisionPrompt"}
    if unknown:
        raise RuntimeError(f"decisions: unknown keys {sorted(unknown)}")
    questions = decisions.get("questions")
    if not isinstance(questions, dict) or not 1 <= len(questions) <= 100:
        raise RuntimeError("decisions.questions must be an object with 1-100 questions")
    prompt = decisions.get("decisionPrompt")
    if prompt is not None and (not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 5000):
        raise RuntimeError("decisions.decisionPrompt must be a non-blank string of at most 5000 chars")
    for name, q in questions.items():
        if not _QUESTION_NAME.match(name):
            raise RuntimeError(f"decisions: question name {name!r} must match ^[A-Za-z0-9_-]{{1,64}}$")
        if not isinstance(q, dict) or q.get("type") not in _QUESTION_TYPES:
            raise RuntimeError(f"decisions.{name}: type must be one of {list(_QUESTION_TYPES)}")
        if not isinstance(q.get("instructions"), str) or not q["instructions"].strip():
            raise RuntimeError(f"decisions.{name}: instructions must be a non-blank string")
        criteria = q.get("criteria")
        if q["type"] == "noul":
            if criteria is not None and (not isinstance(criteria, dict) or set(criteria) != {"true", "false"}):
                raise RuntimeError(f"decisions.{name}: noul criteria, if given, must be {{true, false}}")
        elif q["type"] == "choice":
            if not isinstance(criteria, dict) or not 2 <= len(criteria) <= 255:
                raise RuntimeError(f"decisions.{name}: choice criteria must map 2-255 options to when each applies")
        elif not isinstance(criteria, list) or not 2 <= len(criteria) <= 10:
            raise RuntimeError(f"decisions.{name}: score criteria must list 2-10 levels, lowest first")
    return decisions


def _fmt_probs(probs: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in (probs or {}).items())


def _format_decisions(body: dict) -> str:
    lines = ["Decisions (aggregate over top results; no per-answer sources):"]
    for w in body.get("warnings") or []:
        if isinstance(w, dict) and w.get("code") == "DECISIONS_UNAVAILABLE":
            lines.append("WARNING: DECISIONS_UNAVAILABLE - every answer is a refusal; a retry may answer.")
    answers = ((body.get("decisions") or {}).get("answers")) or {}
    for name, a in answers.items():
        kind = a.get("type") if isinstance(a, dict) else None
        if kind == "noul":
            lines.append(f"- {name}: noul P(true)={a.get('noul')}")
        elif kind == "choice":
            lines.append(
                f"- {name}: choice={a.get('choice')} confidence={a.get('confidence')} "
                f"[{_fmt_probs(a.get('probabilities'))}]"
            )
        elif kind == "score":
            legend = a.get("legend") or {}
            top = str(len(legend) - 1) if legend else "?"
            lines.append(
                f"- {name}: score={a.get('score')}/{top} confidence={a.get('confidence')} "
                f"[{_fmt_probs(a.get('probabilities'))}] legend: {_fmt_probs(legend)}"
            )
        elif kind == "refusal":
            lines.append(f"- {name}: refusal (no answer - not false, not zero)")
        else:
            lines.append(f"- {name}: unrecognized answer {json.dumps(a)[:500]}")
    return "\n".join(lines) + "\n\n---"


def _tool_web_search_exa(args: dict) -> str:
    query = args.get("query") or ""
    num = int(args.get("numResults") or 5)
    num = max(1, min(num, 100))
    payload = {
        "query": query,
        "type": "auto",
        "numResults": num,
        "contents": {"highlights": True},
    }
    decisions = args.get("decisions")
    if decisions is not None:
        payload["decisions"] = _validate_decisions(decisions)
    body = _post("/search", payload)
    text = "\n".join(_format_result(r) for r in (body.get("results") or [])) or "(no results)"
    if decisions is not None:
        text = _format_decisions(body) + "\n" + text
    return _wrap_untrusted(text)


def _tool_web_fetch_exa(args: dict) -> str:
    urls = args.get("urls")
    if isinstance(urls, str):
        urls = [urls]
    if not isinstance(urls, list):
        raise RuntimeError("urls must be a string or list of strings")
    body = _post("/contents", {"urls": urls, "text": True})
    text = "\n".join(_format_result(r) for r in (body.get("results") or [])) or "(no results)"
    return _wrap_untrusted(text)


TOOL_IMPL = {
    "web_search_exa": _tool_web_search_exa,
    "web_fetch_exa": _tool_web_fetch_exa,
}

SERVER_INFO = {"name": "exa-shim", "version": "1.0.0"}
CAPABILITIES = {"tools": {"listChanged": False}}


def _respond(msg_id, result=None, error=None):
    out: dict = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = error
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


def _handle(msg: dict) -> None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        _respond(
            msg_id,
            result={
                "protocolVersion": "2024-11-05",
                "capabilities": CAPABILITIES,
                "serverInfo": SERVER_INFO,
            },
        )
        return
    if method == "notifications/initialized":
        return
    if method == "tools/list":
        _respond(msg_id, result={"tools": TOOLS})
        return
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        impl = TOOL_IMPL.get(name)
        if impl is None:
            _respond(msg_id, error={"code": -32601, "message": f"Unknown tool: {name}"})
            return
        try:
            text = impl(arguments)
            _respond(msg_id, result={"content": [{"type": "text", "text": text}]})
        except Exception as e:
            _respond(
                msg_id,
                result={"content": [{"type": "text", "text": f"ERROR: {e}"}], "isError": True},
            )
        return
    if msg_id is not None:
        _respond(msg_id, error={"code": -32601, "message": f"Method not found: {method}"})


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            _handle(msg)
        except Exception as e:
            sys.stderr.write(f"[exa-shim] unhandled error: {e}\n")
            sys.stderr.flush()


if __name__ == "__main__":
    main()
