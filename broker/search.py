"""Exa and Tavily search routes (moved out of the in-VM shims)."""
from __future__ import annotations

import json
import math
import re

from broker import upstream
from broker.runs import RouteError
from scraper import urlpolicy

EXA_URL = "https://api.exa.ai/search"
TAVILY_URL = "https://api.tavily.com/search"

MAX_QUERY_CHARS = 2000
EXA_FULL_TEXT_CHARS = 8000


def _query(req: dict) -> tuple[str, list[str]]:
    """The query as sent: plain words, plus the `site:` domains for the
    provider's domain filter. A provider may crawl a URL-shaped query live
    (Exa type=auto, Tavily raw content): that would be a fetch of a
    model-built URL, so no URL survives the rewrite."""
    q = req.get("query")
    if not isinstance(q, str) or not q.strip():
        raise RouteError(400, "query is required", "bad_request")
    if len(q) > MAX_QUERY_CHARS:
        raise RouteError(400, f"query too long (max {MAX_QUERY_CHARS} chars)", "bad_request")
    text, domains = urlpolicy.search_terms(q)
    if not text:
        raise RouteError(400, "query needs search words besides site: filters" if domains
                         else "query is empty", "bad_request")
    return text, domains


def _int(req: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = req.get(key, default)
    if v is None:
        v = default
    if isinstance(v, bool) or not (isinstance(v, int) or isinstance(v, float) and math.isfinite(v)):
        raise RouteError(400, f"{key} must be an integer", "bad_request")
    return max(lo, min(int(v), hi))


def _str_list(v) -> list[str]:
    return [s for s in v if isinstance(s, str)] if isinstance(v, list) else []


def _s(v) -> str:
    return v if isinstance(v, str) else ""


def _results(body) -> list:
    """The provider's `results` list; any other shape is no results."""
    v = body.get("results") if isinstance(body, dict) else None
    return v if isinstance(v, list) else []


# Exa Decisions: the shim checks each question against Exa's schema; the
# broker re-checks only what makes them safe to forward.
MAX_DECISIONS_BYTES = 24 * 1024
MAX_DECISION_ANSWERS_BYTES = 64 * 1024


QUESTION_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
QUESTION_TYPES = ("noul", "choice", "score")


def _bad_decisions(why: str) -> RouteError:
    return RouteError(400, f"decisions: {why}", "bad_request")


def _plain(v, what: str) -> str:
    text = urlpolicy.plain_query(v) if isinstance(v, str) else ""
    if not text:
        raise _bad_decisions(f"{what} must be text with letters or digits")
    return text


def _question(name: str, q) -> dict:
    """One question rebuilt from its named fields: the closed ones (name,
    type, noul's true/false, choice option names) checked and kept, the
    free text rewritten to plain words."""
    if not QUESTION_NAME.fullmatch(name):
        raise _bad_decisions("question names must match ^[A-Za-z0-9_-]{1,64}$")
    kind = q.get("type") if isinstance(q, dict) else None
    if kind not in QUESTION_TYPES:
        raise _bad_decisions(f"{name}: type must be one of {list(QUESTION_TYPES)}")
    out = {"type": kind, "instructions": _plain(q.get("instructions"), f"{name}.instructions")}
    criteria = q.get("criteria")
    if criteria is None:
        return out
    if kind == "noul" and isinstance(criteria, dict) and set(criteria) == {"true", "false"}:
        out["criteria"] = {k: _plain(criteria[k], f"{name}.criteria") for k in ("true", "false")}
    elif kind == "choice" and isinstance(criteria, dict):
        # Option names come back as Exa's answer and the shim matches them
        # against what it asked, so they are checked, not rewritten.
        if any(not isinstance(k, str) or urlpolicy.plain_query(k) != k for k in criteria):
            raise _bad_decisions(f"{name}: choice option names may use only letters, digits, "
                                 "single spaces and \" ' - + & , _")
        out["criteria"] = {k: _plain(v, f"{name}.criteria") for k, v in criteria.items()}
    elif kind == "score" and isinstance(criteria, list):
        out["criteria"] = [_plain(v, f"{name}.criteria") for v in criteria]
    else:
        raise _bad_decisions(f"{name}: criteria do not fit type {kind}")
    return out


def _decisions(req: dict) -> dict | None:
    """`decisions` as forwarded to Exa: an object of 1-100 questions, bounded
    in size, rebuilt from its named fields. Model-authored like the query
    (Exa may fetch a URL it is handed), so every free-text value is
    rewritten to plain words the same way."""
    d = req.get("decisions")
    if d is None:
        return None
    questions = d.get("questions") if isinstance(d, dict) else None
    if not isinstance(questions, dict) or not 1 <= len(questions) <= 100:
        raise RouteError(400, "decisions must be {questions: {...}} with 1-100 questions",
                         "bad_request")
    if len(json.dumps(d).encode("utf-8")) > MAX_DECISIONS_BYTES:
        raise RouteError(400, f"decisions too large (max {MAX_DECISIONS_BYTES} bytes)",
                         "bad_request")
    out: dict = {}
    if "decisionPrompt" in d:
        out["decisionPrompt"] = _plain(d["decisionPrompt"], "decisionPrompt")
    out["questions"] = {name: _question(name, q) for name, q in questions.items()}
    return out


def _bounded(v, limit: int):
    """`v` if it serializes within `limit` bytes, else None."""
    return v if len(json.dumps(v).encode("utf-8")) <= limit else None


def exa_search(ctx: upstream.Ctx, req: dict) -> dict:
    query, domains = _query(req)
    num = _int(req, "numResults", 5, 1, 100)
    full_text = req.get("fullText") is True
    decisions = _decisions(req)
    key = ctx.creds.get("exa-api-key", "")
    if not key:
        raise RouteError(503, "Exa not configured", "not_configured")
    ctx.run.spend("exa")
    contents = ({"text": {"maxCharacters": EXA_FULL_TEXT_CHARS}} if full_text
                else {"highlights": True})
    payload = {"query": query, "type": "auto", "numResults": num, "contents": contents}
    if domains:
        payload["includeDomains"] = domains
    if decisions is not None:
        payload["decisions"] = decisions
    status, data = upstream.call(
        ctx, "Exa", "POST", EXA_URL,
        {"Content-Type": "application/json", "x-api-key": key},
        json.dumps(payload).encode("utf-8"), impersonate=True)
    if status >= 400:
        raise RouteError(502, f"Exa HTTP {status}", "upstream", upstream_status=status)
    body = upstream.parse_json("Exa", data)
    results = []
    for r in _results(body):
        if not isinstance(r, dict):
            continue
        results.append({
            "title": _s(r.get("title")), "url": _s(r.get("url")),
            "publishedDate": _s(r.get("publishedDate")), "author": _s(r.get("author")),
            "highlights": _str_list(r.get("highlights")), "text": _s(r.get("text")),
        })
    for r in results:
        ctx.run.harvest([r["url"]])
        ctx.run.harvest(urlpolicy.extract_urls(r["text"] + "\n" + "\n".join(r["highlights"])))
    if decisions is None:
        return {"results": results}
    # Decision answers are Exa's LLM text over results the model's own
    # questions steered: shown to the model (the shim renders only the
    # numbers it can check), never harvested.
    warnings = body.get("warnings") if isinstance(body, dict) else None
    return {"results": results,
            "decisions": _bounded(body.get("decisions") if isinstance(body, dict) else None,
                                  MAX_DECISION_ANSWERS_BYTES),
            "warnings": _bounded(warnings if isinstance(warnings, list) else [],
                                 MAX_DECISION_ANSWERS_BYTES) or []}


def tavily_search(ctx: upstream.Ctx, req: dict) -> dict:
    query, domains = _query(req)
    max_results = _int(req, "max_results", 5, 1, 20)
    depth = req.get("search_depth") or "basic"
    if depth not in ("basic", "advanced"):
        raise RouteError(400, "search_depth must be basic or advanced", "bad_request")
    raw = req.get("include_raw_content") is True
    key = ctx.creds.get("tavily-api-key", "")
    if not key:
        raise RouteError(503, "Tavily not configured", "not_configured")
    ctx.run.spend("tavily")
    payload = {"query": query, "max_results": max_results, "search_depth": depth,
               "include_answer": True, "include_raw_content": raw}
    if domains:
        payload["include_domains"] = domains
    status, data = upstream.call(
        ctx, "Tavily", "POST", TAVILY_URL,
        {"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        json.dumps(payload).encode("utf-8"), impersonate=True)
    if status >= 400:
        raise RouteError(502, f"Tavily HTTP {status}", "upstream", upstream_status=status)
    body = upstream.parse_json("Tavily", data)
    if not isinstance(body, dict):
        body = {}
    results = []
    for r in _results(body):
        if not isinstance(r, dict):
            continue
        results.append({"title": _s(r.get("title")), "url": _s(r.get("url")),
                        "content": _s(r.get("content")),
                        "raw_content": _s(r.get("raw_content"))})
    for r in results:
        ctx.run.harvest([r["url"]])
        ctx.run.harvest(urlpolicy.extract_urls(r["content"] + "\n" + r["raw_content"]))
    # `answer` is LLM text generated from the model's own query, so it can
    # echo a model-authored URL: shown to the model, never harvested.
    return {"answer": _s(body.get("answer")), "results": results}
