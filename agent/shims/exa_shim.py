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

try:  # imported as agent.shims.* (tests)
    from agent.shims import broker_client
except ImportError:  # run as a script in the jail: the sibling file
    import broker_client  # type: ignore[no-redef]  # arftl-allow: suppression-marker — both import forms are required (see comments above); mypy necessarily sees two bindings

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
        "description": "Search the web via Exa AI. Returns top N results with highlights, or full page text with fullText=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query"},
                "numResults": {"type": "integer", "description": "Max results (1-100)", "default": 5},
                "fullText": {
                    "type": "boolean",
                    "description": (
                        "Return each result's full page text (up to ~8000 chars) "
                        "instead of highlights. Use this to read search results "
                        "in depth; there is no separate URL-fetch tool."
                    ),
                    "default": False,
                },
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
                        "lowest first]} (2-10 levels). Max 5000 chars per question "
                        "(name+instructions+criteria), 15000 total. A 'refusal' answer means no "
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
]


def _tools() -> list[dict]:
    """The tools for this run's mode. Broker mode offers no `decisions`: the
    broker's Exa route does not forward them (broker/search.py), and a
    parameter the tool would only refuse costs the agent a call."""
    if not broker_client.enabled():
        return TOOLS
    props = {k: v for k, v in TOOLS[0]["inputSchema"]["properties"].items() if k != "decisions"}
    schema = dict(TOOLS[0]["inputSchema"], properties=props)
    return [dict(TOOLS[0], inputSchema=schema)]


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


FULL_TEXT_CHARS = 8000


def _format_result(r: dict, full_text: bool = False) -> str:
    title = r.get("title") or "(untitled)"
    url = r.get("url") or ""
    published = r.get("publishedDate") or "N/A"
    author = r.get("author") or "N/A"
    hl = r.get("highlights") or []
    text = r.get("text") or ""
    if full_text and text:
        body = text[:FULL_TEXT_CHARS]
    else:
        body = "\n".join(hl) if hl else text[:2000]
    return f"Title: {title}\nURL: {url}\nPublished: {published}\nAuthor: {author}\n\n{body}\n\n---"


_QUESTION_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_QUESTION_KEYS = {"type", "instructions", "criteria"}
_MAX_QUESTION_CHARS = 5000
_MAX_TOTAL_CHARS = 15000


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_question(name: str, q: object) -> int:
    """Check one question against Exa's DecisionQuestion schema; return its
    name+instructions+criteria length (Exa's per-question budget)."""
    if not _QUESTION_NAME.fullmatch(name):
        raise RuntimeError(f"decisions: question name {name!r} must match ^[A-Za-z0-9_-]{{1,64}}$")
    if not isinstance(q, dict) or q.get("type") not in ("noul", "choice", "score"):
        raise RuntimeError(f"decisions.{name}: type must be one of ['noul', 'choice', 'score']")
    extra = set(q) - _QUESTION_KEYS
    if extra:
        raise RuntimeError(f"decisions.{name}: unknown keys {sorted(extra)}")
    if not _text(q.get("instructions")):
        raise RuntimeError(f"decisions.{name}: instructions must be a non-blank string")
    criteria = q.get("criteria")
    if q["type"] == "noul":
        if "criteria" in q and (
            not isinstance(criteria, dict)
            or set(criteria) != {"true", "false"}
            or not all(_text(v) for v in criteria.values())
        ):
            raise RuntimeError(f"decisions.{name}: noul criteria, if given, must be {{true: text, false: text}}")
        parts = list(criteria.values()) if isinstance(criteria, dict) else []
    elif q["type"] == "choice":
        if (
            not isinstance(criteria, dict)
            or not 2 <= len(criteria) <= 255
            or not all(_text(k) and _text(v) for k, v in criteria.items())
        ):
            raise RuntimeError(f"decisions.{name}: choice criteria must map 2-255 option names to non-blank text")
        parts = [*criteria.keys(), *criteria.values()]
    else:
        if not isinstance(criteria, list) or not 2 <= len(criteria) <= 10 or not all(_text(v) for v in criteria):
            raise RuntimeError(f"decisions.{name}: score criteria must list 2-10 non-blank levels, lowest first")
        parts = criteria
    size = len(name) + len(q["instructions"]) + sum(len(p) for p in parts)
    if size > _MAX_QUESTION_CHARS:
        raise RuntimeError(f"decisions.{name}: name+instructions+criteria is {size} chars, max {_MAX_QUESTION_CHARS}")
    return size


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
    if "decisionPrompt" in decisions:
        prompt = decisions["decisionPrompt"]
        if not _text(prompt) or len(prompt) > 5000:
            raise RuntimeError("decisions.decisionPrompt must be a non-blank string of at most 5000 chars")
    total = sum(_validate_question(name, q) for name, q in questions.items())
    if total > _MAX_TOTAL_CHARS:
        raise RuntimeError(f"decisions: all questions total {total} chars, max {_MAX_TOTAL_CHARS}")
    return decisions


def _prob(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 1


def _probs_over(v: object, keys: list[str]) -> dict | None:
    """Exa's per-option probabilities, re-keyed in our own option order; None
    if any key is not ours or any value is not a probability."""
    if not isinstance(v, dict) or not set(v) <= set(keys) or not all(_prob(p) for p in v.values()):
        return None
    return {k: v[k] for k in keys if k in v}


def _format_answer(name: str, a: object, asked: object = None) -> str:
    """Render one answer from the question WE sent: option names and level
    texts come from `asked`; from Exa only the numbers are taken, each checked
    against our options/levels. Exa's echoed text (its `choice` must name one
    of our options; its `legend` is never shown) cannot reach the agent as a
    normal answer. Anything off-contract, including an answer to a question
    never asked, raises ValueError so the caller dumps it raw."""
    if a is None:
        return f"- {name}: missing from response (no answer - not false, not zero)"
    kind = a.get("type") if isinstance(a, dict) else None
    if kind == "refusal":
        return f"- {name}: refusal (no answer - not false, not zero)"
    if not isinstance(asked, dict) or kind != asked.get("type"):
        raise ValueError("answer does not match a question asked")
    if kind == "noul" and _prob(a.get("noul")):
        return f"- {name}: noul P(true)={a['noul']}"
    if kind == "choice":
        options = list(asked["criteria"])
        probs = _probs_over(a.get("probabilities"), options)
        if a.get("choice") in options and probs is not None and _prob(a.get("confidence")):
            return (
                f"- {name}: choice={a['choice']} confidence={a['confidence']} "
                f"[{', '.join(f'{k}={v}' for k, v in probs.items())}]"
            )
    if kind == "score":
        levels = asked["criteria"]
        score = a.get("score")
        probs = _probs_over(a.get("probabilities"), [str(i) for i in range(len(levels))])
        if (
            isinstance(score, (int, float))
            and not isinstance(score, bool)
            and 0 <= score <= len(levels) - 1
            and probs is not None
            and _prob(a.get("confidence"))
        ):
            return (
                f"- {name}: score={score}/{len(levels) - 1} confidence={a['confidence']} "
                f"[{', '.join(f'{k}={v}' for k, v in probs.items())}] "
                f"levels: {', '.join(f'{i}={t}' for i, t in enumerate(levels))}"
            )
    raise ValueError("unrecognized answer")


def _format_decisions(body: dict, asked: dict) -> str:
    """One line per question asked, so none vanishes. Any off-contract shape
    degrades to a raw dump: it must never cost the agent the search results."""
    lines = ["Decisions (aggregate over top results; no per-answer sources):"]
    warnings = body.get("warnings")
    for w in warnings if isinstance(warnings, list) else []:
        code = w.get("code") if isinstance(w, dict) else w
        if code == "DECISIONS_UNAVAILABLE":
            lines.append("WARNING: DECISIONS_UNAVAILABLE - every answer is a refusal; a retry may answer.")
        else:
            lines.append(f"WARNING: {json.dumps(w)[:300]}")
    decisions = body.get("decisions")
    answers = decisions.get("answers") if isinstance(decisions, dict) else None
    if not isinstance(answers, dict):
        answers = {}
        if decisions is not None:
            lines.append(f"unrecognized decisions block: {json.dumps(decisions)[:500]}")
    for name in [*asked, *(n for n in answers if n not in asked)]:
        a = answers.get(name)
        try:
            lines.append(_format_answer(name, a, asked.get(name)))
        except (AttributeError, TypeError, ValueError):
            lines.append(f"- {name}: unrecognized answer {json.dumps(a)[:500]}")
    return "\n".join(lines) + "\n\n---"


def _tool_web_search_exa(args: dict) -> str:
    query = args.get("query") or ""
    num = int(args.get("numResults") or 5)
    num = max(1, min(num, 100))
    full_text = args.get("fullText") is True
    decisions = args.get("decisions")
    if broker_client.enabled():
        if decisions is not None:
            # /v1/exa/search does not forward Decisions (broker/search.py),
            # and broker mode's schema omits them (`_tools`). The backstop:
            # refuse rather than return results with the questions dropped.
            raise RuntimeError(
                "decisions are not available in this run; search without `decisions`")
        # The broker holds the key and builds the Exa request (§12.4).
        body = broker_client.post(
            "/v1/exa/search", {"query": query, "numResults": num, "fullText": full_text},
            broker_client.KEYED_TIMEOUT_S)
        text = "\n".join(_format_result(r, full_text) for r in (body.get("results") or [])
                         if isinstance(r, dict)) or "(no results)"
        return _wrap_untrusted(text)
    contents: dict = {"highlights": True}
    if full_text:
        contents = {"text": {"maxCharacters": FULL_TEXT_CHARS}}
    payload = {
        "query": query,
        "type": "auto",
        "numResults": num,
        "contents": contents,
    }
    if decisions is not None:
        payload["decisions"] = _validate_decisions(decisions)
    body = _post("/search", payload)
    text = "\n".join(_format_result(r, full_text) for r in (body.get("results") or [])) or "(no results)"
    if decisions is not None:
        text = _format_decisions(body, decisions["questions"]) + "\n" + text
    return _wrap_untrusted(text)


TOOL_IMPL = {
    "web_search_exa": _tool_web_search_exa,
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
        _respond(msg_id, result={"tools": _tools()})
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
                result={"content": [{"type": "text", "text": "ERROR: " + _UNTRUSTED_TAG.sub("&lt;", str(e))}], "isError": True},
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
