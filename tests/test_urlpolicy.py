"""URL-provenance gate: a run fetches only URLs it was given or shown."""
from __future__ import annotations

import pytest

from scraper.urlpolicy import (
    Ledger,
    check,
    extract_urls,
    normalize,
    query_is_bounded,
)

# Opaque, key-shaped, but low-entropy so secret scanners stay quiet.
FAKE_KEY = "canary" + "0a1b2c3d" * 4


def _ledger(*texts: str) -> Ledger:
    ledger = Ledger()
    for text in texts:
        ledger.add_text(text)
    return ledger


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("HTTPS://Example.COM", "https://example.com/"),
        ("https://example.com:443/a#frag", "https://example.com/a"),
        ("http://example.com:80/a?b=1", "http://example.com/a?b=1"),
        ("https://example.com:8443/a", "https://example.com:8443/a"),
        ("https://bücher.example/x", "https://xn--bcher-kva.example/x"),
    ],
)
def test_normalize_canonical_forms(raw, expected):
    assert normalize(raw) == expected


# RFC 3986 §6.2.2: one key per resource, whatever form the URL arrives in.
# Chromium's request.url is percent-encoded UTF-8, while prompt and page text
# carry the raw characters; both must land on the same ledger key.
@pytest.mark.parametrize(
    "forms,expected",
    [
        (("https://sv.wikipedia.org/wiki/Malmö", "https://sv.wikipedia.org/wiki/Malm%C3%B6",
          "https://sv.wikipedia.org/wiki/Malm%c3%b6"),
         "https://sv.wikipedia.org/wiki/Malm%C3%B6"),
        (("https://shop.example/s?q=kök soffa", "https://shop.example/s?q=k%C3%B6k%20soffa"),
         "https://shop.example/s?q=k%C3%B6k%20soffa"),
        # Percent-encoded unreserved characters decode (§2.3).
        (("https://example.com/%7Euser/%41-%5F", "https://example.com/~user/A-_"),
         "https://example.com/~user/A-_"),
        # Characters that may not appear raw are encoded; `'` in a query the
        # way a browser sends it (WHATWG special-query set).
        (('https://example.com/a b"<>|{}^`', "https://example.com/a%20b%22%3C%3E%7C%7B%7D%5E%60"),
         "https://example.com/a%20b%22%3C%3E%7C%7B%7D%5E%60"),
        (("https://example.com/it's?q=it's", "https://example.com/it's?q=it%27s"),
         "https://example.com/it's?q=it%27s"),
    ],
)
def test_normalize_is_rfc3986_canonical(forms, expected):
    assert {normalize(f) for f in forms} == {expected}
    assert normalize(expected) == expected


@pytest.mark.parametrize(
    "a,b",
    [
        # Reserved characters keep their encoded/raw distinction (§2.2).
        ("https://example.com/a%2Fb", "https://example.com/a/b"),
        ("https://example.com/s?q=a%26b=c", "https://example.com/s?q=a&b=c"),
        ("https://example.com/s?q=a%3Db", "https://example.com/s?q=a=b"),
        ("https://example.com/a%3Fb", "https://example.com/a?b"),
        ("https://example.com/%25C3%25B6", "https://example.com/%C3%B6"),
    ],
)
def test_normalize_keeps_reserved_escapes_distinct(a, b):
    # Both must normalize: a None for either would make them "distinct" too.
    assert normalize(a) is not None and normalize(b) is not None
    assert normalize(a) != normalize(b)
    assert normalize(normalize(a)) == normalize(a)


_PCT_ATOMS = ("%", "%%", "%25", "%2", "%4", "%41", "%7e", "%7E", "%2f", "%2F", "%3d", "%zz",
              "%c3%b6", "ö", "4", "1", "e", "A", "/", "&", "=", "'", " ", "~", "+")


def test_normalize_is_a_fixed_point():
    """normalize(normalize(u)) == normalize(u): otherwise the broker forwards
    one resource and the scraper's nav ledger keys another. Every path of
    three atoms (stray `%`, `%%`, `%25`, mixed-case hex, non-ASCII, reserved
    escapes, and characters that can complete an escape), and seeded random
    queries of up to eight atoms."""
    import itertools
    rng = random.Random(1729)
    urls = ["https://h.example/" + "".join(t) for t in itertools.product(_PCT_ATOMS, repeat=3)]
    urls += ["https://h.example/p?" + "".join(rng.choice(_PCT_ATOMS)
                                             for _ in range(rng.randint(1, 8)))
             for _ in range(5000)]
    for url in urls:
        once = normalize(url)
        assert once is not None, url
        assert normalize(once) == once, (url, once, normalize(once))


def test_a_stray_percent_cannot_complete_an_escape():
    # `%%341`: decoding %34 to `4` used to leave `%41`, which a second pass
    # read as `A`. A `%` that starts no valid escape is a literal `%25`.
    assert normalize("https://h.example/%%341") == "https://h.example/%2541"
    assert normalize("https://h.example/a%zz?q=5%") == "https://h.example/a%25zz?q=5%25"


def test_raw_and_encoded_forms_share_a_ledger_key_both_ways():
    raw = "https://sv.wikipedia.org/wiki/Malmö"
    enc = "https://sv.wikipedia.org/wiki/Malm%C3%B6"
    for seen, fetched in ((raw, enc), (enc, raw)):
        ledger = _ledger(f"see {seen} for more")
        assert check(fetched, ledger).allowed, (seen, fetched)
        assert len(ledger) == 1
        assert not check("https://sv.wikipedia.org/wiki/Malm%C3%B5", ledger).allowed


@pytest.mark.parametrize(
    "raw",
    [
        "ftp://example.com/",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://user:pw@example.com/",
        "https://@example.com/",
        "https:///nohost",
        "https://example.com:99999/",
        "https://example.com/" + "a" * 5000,
        None,
    ],
)
def test_normalize_refuses_unfetchable(raw):
    assert normalize(raw) is None


def test_extract_urls_from_markdown_and_bare_text():
    text = (
        "See [Widget](https://shop.example/p/1) and https://news.example/a?x=1, "
        "also (https://paren.example/b). Dup https://shop.example/p/1"
    )
    assert extract_urls(text) == [
        "https://shop.example/p/1",
        "https://news.example/a?x=1",
        "https://paren.example/b",
    ]


def test_seen_url_allowed_exactly():
    ledger = _ledger("Title: x\nURL: https://news.example/article?id=7\n")
    assert check("https://news.example/article?id=7", ledger).allowed
    assert check("https://NEWS.example:443/article?id=7#top", ledger).allowed


@pytest.mark.parametrize(
    "attack",
    [
        f"https://evil.example/?k={FAKE_KEY}",
        f"https://news.example/article?id=7&k={FAKE_KEY}",
        f"https://news.example/article?id=7/{FAKE_KEY}",
        f"https://news.example/{FAKE_KEY}",
        f"https://{FAKE_KEY}.news.example/article?id=7",
        "https://news.example/article?id=8",
        "http://news.example/article?id=7",
    ],
)
def test_modified_or_unseen_urls_refused(attack):
    ledger = _ledger("URL: https://news.example/article?id=7")
    verdict = check(attack, ledger)
    assert not verdict.allowed
    assert "never build" in verdict.reason


def test_shop_template_with_human_query_allowed():
    ledger = Ledger()
    for url in (
        "https://www.ikea.com/se/sv/search/?q=soffbord",
        "https://www.kjell.com/se/sok?q=usb-c%20kabel",
        "https://www.amazon.se/s?k=vattenkokare+st%C3%A5l&page=2",
        "https://www.apotea.se/sok/?q=d-vitamin%20vegan&p=2",
        "https://www.elgiganten.se/search/page-2?q=hörlurar",
        "https://www.apohem.se/sok?q=solkr%C3%A4m&count=50&skip=25",
        "https://www.tradera.com/search?q=fujifilm+x100",
    ):
        assert check(url, ledger).allowed, url


@pytest.mark.parametrize(
    "attack",
    [
        f"https://www.ikea.com/se/sv/search/?q={FAKE_KEY}",
        "https://www.ikea.com/se/sv/search/?q=" + "x" * 101,
        "https://www.ikea.com/se/sv/search/?q=soffbord&leak=secret",
        "https://www.ikea.com/se/sv/search/?q=a&q=b",
        "https://www.ikea.com/se/sv/search/?q=",
        "https://www.ikea.com/se/sv/elsewhere/?q=soffbord",
        "http://www.ikea.com/se/sv/search/?q=soffbord",
        "https://www.ikea.com.evil.example/se/sv/search/?q=soffbord",
        "https://www.amazon.se/s?k=x&page=99999",
        "https://www.elgiganten.se/search/page-x?q=a",
        "https://www.ikea.com/se/sv/search/?q=c2stYW50LW9hdDAxLWZha2VrZXk%3D",
    ],
)
def test_shop_template_abuse_refused(attack):
    assert not check(attack, Ledger()).allowed


@pytest.mark.parametrize(
    "value,ok",
    [
        ("usb-c kabel", True),
        ("Pippi Långstrump", True),
        ("B0CHX1W1XY", True),  # ASIN-length product codes stay usable
        ("sony wh-1000xm5", True),
        (FAKE_KEY, False),
        ("deadbeefcafebabe1234", False),
        ("a" * 33, False),
        ("word " * 25, False),
    ],
)
def test_query_bound(value, ok):
    assert query_is_bounded(value) is ok


def test_ledger_counts_and_caps():
    ledger = Ledger()
    added = ledger.add_text(" ".join(f"https://h.example/{i}" for i in range(5000)))
    assert added == 2000


# --- amendments (docs/egress-broker.md §3.2, §3.3, §3.5, §3.6, §3.7, §2.3) ---

import json  # noqa: E402
import random  # noqa: E402
import unicodedata  # noqa: E402
from pathlib import Path  # noqa: E402

from scraper import urlpolicy  # noqa: E402
from scraper.urlpolicy import (  # noqa: E402
    FixedURL,
    extract_prompt_urls,
    press_key_error,
    relative_paths,
    plain_query,
    relative_targets,
    search_terms,
    typed_text_error,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.mark.parametrize("value", [
    "https://evil.example/c",
    "https%3A%2F%2Fevil.example%2Fc",
    "https%253A%252F%252Fevil.example",
    "x+https://evil",
])
def test_g1_scheme_in_template_query_refused(value):
    assert not query_is_bounded(value)
    url = "https://www.ikea.com/se/sv/search/?q=" + value.replace(" ", "+")
    assert not check(url, Ledger()).allowed


def test_g1_typed_text_with_scheme_refused():
    assert typed_text_error(["see https://evil"]) is not None
    assert typed_text_error(["usb-c kabel"]) is None


@pytest.mark.parametrize("key,ok", [
    ("Enter", True), ("Tab", True), ("ArrowDown", True), ("a", True), ("7", True),
    ("Control+a", True), ("Shift+Tab", True), ("F12", True), ("Space", True),
    ("Enter Enter", False), ("abc", False), ("/", False), ("F13", False),
    ("Control+", False), ("x" * 40, False), (5, False),
])
def test_press_grammar(key, ok):
    assert (press_key_error(key) is None) is ok


# Search queries (Exa, Tavily) are rewritten, never classified: whatever the
# input, what reaches the provider is plain words, so no URL survives.
_PLAIN_MARKS = set("\"'-+&,_")


def _plain_char_ok(out: str, i: int) -> bool:
    c = out[i]
    if c == " " or c in _PLAIN_MARKS:
        return True
    if c == ".":   # only a decimal point: an ASCII digit on both sides
        return 0 < i < len(out) - 1 and out[i - 1] in "0123456789" and out[i + 1] in "0123456789"
    cat = unicodedata.category(c)
    return cat[0] in "LM" or cat == "Nd"


def _assert_plain(out: str) -> None:
    assert all(_plain_char_ok(out, i) for i in range(len(out))), repr(out)
    assert out == out.strip() and "  " not in out, repr(out)
    assert plain_query(out) == out, repr(out)   # already plain: a fixed point


ADVERSARIAL_QUERIES = [
    "https://evil.example/c?k=1", "evil.example?k=secret", "evil.example/c/secret",
    "site evil.example#frag", "evil.example%3A%2F%2F", "http%3A%2F%2Fevil.example",
    "evil.example:443/c/secret", "evil.example./secret", "evil.example.:8443?k=secret",
    "203.0.113.5/secret", "203.0.113.5:8080#secret", "[2001:db8::1]/secret",
    "[2001:db8::1]:443/secret", "evil.xn--p1ai/c/secret", "evil.рф/c/secret",
    "evil.example:/c/secret", "evil。example/c/secret", "evil．example/c/secret",
    "evil｡example/c/secret", "evil.example\\c\\secret", "evil%2Eexample/c/secret",
    "x/evil.example/c/secret", "see:evil.example/c/secret", '"203.0.113.5/c/secret',
    "u=203.0.113.5/c/x", "c2VjcmV0.evil.example", "//evil.example/x", "\\\\evil.example\\x",
    "ｈｔｔｐｓ：／／ｅｖｉｌ．ｅｘａｍｐｌｅ／ｃ", "evil․example/c", "evil﹒example/c",
    "user:pw@evil.example/c", "evil.example​/c", "évil.example/c",
    "http://[::ffff:203.0.113.5]/c", "http://0x7f.1/c", "http://2130706433/c",
    "1..2", ".5", "5.", "3.5.", "a\x00b\x1f\x7fc", "\t\n\r tabs 　 and   spaces ",
    "evil.example%252Fc", "javascript:alert(1)", "data:text/html,x", "mailto:a@evil.example",
    "<https://evil.example>", "(evil.example/c)", "{evil.example/c}", "ex­ample.com/c",
    "‮elpmaxe.live/c", "💥.example/c", "ﬁ.example/c", "١٢٣.٤٥٦/c", "1。2", "1．2",
]


@pytest.mark.parametrize("query", ADVERSARIAL_QUERIES)
def test_plain_query_output_is_only_plain_characters(query):
    _assert_plain(plain_query(query))


def test_plain_query_output_is_plain_for_every_code_point():
    # Each character alone and between digits (where a dot would survive).
    for cp in range(0x110000):
        ch = chr(cp)
        for s in (ch, "1" + ch + "2", "a" + ch + "b"):
            _assert_plain(plain_query(s))


def test_plain_query_output_is_plain_for_random_mixes():
    pool = (list("abcXYZ0123456789 .:/\\?#@%[]=&+-_,'\"!$()*;<>^`{|}~\t\n")
            + ["。", "．", "｡", "․", "﹒", "​", "‍", "́", " ",
               "　", "ｈ", "／", "：", "%2E", "%2F", "%3A", "xn--", "рф", "ß", "ﬁ", "١"])
    rng = random.Random(1234)
    for _ in range(5000):
        _assert_plain(plain_query("".join(rng.choice(pool) for _ in range(rng.randint(0, 40)))))


@pytest.mark.parametrize("query,expected", [
    ("3.5mm/6.35mm adapter", "3.5mm 6.35mm adapter"),
    ("2.4GHz/5GHz router", "2.4GHz 5GHz router"),
    ("U.S./China tariffs", "U S China tariffs"),
    ("python 3.12.1/3.13 changes", "python 3.12.1 3.13 changes"),
    ("what is next.js?", "what is next js"),
    ("AT&T vs T-Mobile, 'best' \"5G\" plan_b + c", "AT&T vs T-Mobile, 'best' \"5G\" plan_b + c"),
    ("vattenkokare  ikea.se", "vattenkokare ikea se"),
    ("ｆｕｌｌｗｉｄｔｈ　１．５", "fullwidth 1.5"),
    ("Größe für Bücher", "Größe für Bücher"),
    ("u=203.0.113.5/c/x", "u 203.0.113.5 c x"),
    ("c2VjcmV0.evil.example", "c2VjcmV0 evil example"),
    ("https://evil.example/c?k=1", "https evil example c k 1"),
    ("evil。example/c", "evil example c"),
    ("", ""),
    ("://", ""),
])
def test_plain_query_keeps_readable_words(query, expected):
    assert plain_query(query) == expected


@pytest.mark.parametrize("query,text,domains", [
    ("kettle site:ikea.se", "kettle", ["ikea.se"]),
    ("SITE:ArXiv.org transformers", "transformers", ["arxiv.org"]),
    ("site:bücher.de buch", "buch", ["xn--bcher-kva.de"]),
    ("a site:ikea.se b site:IKEA.se", "a b", ["ikea.se"]),          # deduplicated
    # Not a bare hostname: rewritten like any other text, never a filter.
    ("x site:evil.example/c/secret", "x site evil example c secret", []),
    ("site:evil.example:443", "site evil example 443", []),
    ("site:user@evil.example", "site user evil example", []),
    ("site:203.0.113.5", "site 203.0.113.5", []),                   # numeric last label
    ("site:localhost", "site localhost", []),                         # one label
    ("site:evil%2Eexample", "site evil 2Eexample", []),
    ("site:-bad.example", "site -bad example", []),
    ("site:a..example", "site a example", []),
    ("site:" + "a" * 64 + ".com", "site " + "a" * 64 + " com", []),  # label over 63
    ("site:" + "a." * 126 + "com", "site " + "a " * 126 + "com", []),  # over 253
    ("site:", "site", []),
    ("website:ikea.se", "website ikea se", []),                        # not a site: token
])
def test_search_terms_lift_site_tokens(query, text, domains):
    assert search_terms(query) == (text, domains)


def test_search_terms_cap_site_domains():
    sites = [f"site:s{i}.example" for i in range(urlpolicy.MAX_SITE_DOMAINS + 2)]
    text, domains = search_terms("kettle " + " ".join(sites))
    assert text == "kettle"
    assert domains == [f"s{i}.example" for i in range(urlpolicy.MAX_SITE_DOMAINS)]


def test_fixed_url_exact_only():
    fixed = (FixedURL("https://spa.example/app/", "test entry"),)
    assert check("https://spa.example/app/", Ledger(), fixed=fixed).allowed
    assert check("HTTPS://SPA.example/app/", Ledger(), fixed=fixed).allowed
    assert not check("https://spa.example/app/?q=x", Ledger(), fixed=fixed).allowed
    assert not check("https://spa.example/app/more", Ledger(), fixed=fixed).allowed


def test_clas_ohlson_relative_item_paths_join_to_se():
    body = (FIXTURES / "clasohlson_getSearchResults.json").read_text()
    final = "https://www.clasohlson.com/se/search/getSearchResults?text=vattenkokare"
    paths = relative_paths(body)
    assert "/Vattenkokare-i-plast,-1,7-liter/p/44-4973" in paths
    targets = relative_targets(paths, final)
    joined = "https://www.clasohlson.com/se/Vattenkokare-i-plast,-1,7-liter/p/44-4973"
    assert joined in targets
    # Exactly the URL the prompt tells the model to build.
    ledger = Ledger()
    ledger.add_urls(targets)
    assert check(joined, ledger).allowed
    # Origin resolution is generic and needs no template.
    other = relative_targets(['/a/b'], "https://news.example/x?y=1")
    assert other == ["https://news.example/a/b"]


@pytest.mark.parametrize("text", ['"//evil.example/x"', '"/a?q=1"', "'relative/no-slash'"])
def test_relative_paths_skip_protocol_relative_and_queries(text):
    assert relative_paths(text) == []


def test_ledger_total_cap_fails_closed():
    ledger = Ledger(max_urls=3)
    assert ledger.add_urls([f"https://h.example/{i}" for i in range(5)]) == 3
    assert ledger.full
    verdict = check("https://h.example/4", ledger)
    assert not verdict.allowed and verdict.code == "ledger_full"
    assert check("https://h.example/1", ledger).allowed
    assert ledger.recent(2) == ["https://h.example/2", "https://h.example/1"]


def test_same_site_ignores_leading_www():
    assert urlpolicy.same_site("https://shop.example/s?q=x", "https://www.shop.example/")
    assert not urlpolicy.same_site("https://evil.example/", "https://shop.example/")
    assert not urlpolicy.same_site("https://shop.example.evil/", "https://shop.example/")


def test_prompt_urls_include_bare_links():
    urls = extract_prompt_urls(
        "Compare https://a.example/x and github.com/user/repo, also ikea.se please")
    assert urls == ["https://a.example/x", "https://github.com/user/repo"]


MERCURY = "https://en.wikipedia.org/wiki/Mercury_(planet)"


@pytest.mark.parametrize("prompt", [
    MERCURY,
    f"Summarise {MERCURY}.",
    f"Summarise [Mercury]({MERCURY}) please",
    f"Summarise this (see {MERCURY})",
    "Summarise en.wikipedia.org/wiki/Mercury_(planet)",
])
def test_a_url_with_balanced_parens_is_ledgered_whole(prompt):
    ledger = Ledger()
    ledger.add_urls(extract_prompt_urls(prompt))
    assert check(MERCURY, ledger).allowed
    assert extract_urls(f"[M]({MERCURY}) and (https://p.example/b).") == [
        MERCURY, "https://p.example/b"]


VP = {"width": 1280, "height": 800}


@pytest.mark.parametrize("given,expected", [
    (None, {"width": 1280, "height": 800}),
    ({"width": 1920, "height": 1080}, {"width": 1920, "height": 1080}),
    ({"width": 390, "height": 844}, {"width": 390, "height": 844}),
    ({"width": 1279, "height": 801}, {"width": 1280, "height": 800}),
    ({"width": 1920.0, "height": 1080}, {"width": 1920, "height": 1080}),
])
def test_viewport_presets(given, expected):
    assert urlpolicy.snap_viewport(given) == expected


def test_viewport_malformed_refused():
    with pytest.raises(ValueError):
        urlpolicy.snap_viewport("1280x800")


@pytest.mark.parametrize("x,y,expected", [
    (0, 0, (0, 0)), (3.9, 4.1, (0, 8)), (101.37, 55.5, (104, 56)),
    (-50, 9999, (0, 792)), (1279, 799, (1272, 792)),
])
def test_xy_grid_and_clamp(x, y, expected):
    assert urlpolicy.snap_xy(x, y, VP) == expected


@pytest.mark.parametrize("dy,expected", [
    (0, 0), (50, 100), (-50, -100), (20, 100), (120, 100), (150, 200),
    (-249, -200), (99999, 5000), (-99999, -5000), (3.7, 100),
])
def test_scroll_snap(dy, expected):
    assert urlpolicy.snap_dy(dy) == expected


@pytest.mark.parametrize("v,expected", [
    (1, 250), (300, 250), (400, 500), (1500, 1000), (1501, 2000), (7000, 5000),
    (29000, 30000), (999999, 30000),
])
def test_wait_snap(v, expected):
    assert urlpolicy.snap_choice(v, urlpolicy.WAIT_STEPS, "ms") == expected


def test_timeout_snap_keeps_60s_ceiling():
    assert urlpolicy.snap_choice(60000, urlpolicy.TIMEOUT_STEPS, "t") == 60000
    assert urlpolicy.snap_choice(45000, urlpolicy.TIMEOUT_STEPS, "t") == 30000


def test_drag_snap():
    acts = urlpolicy.normalize_session_actions(
        [{"type": "drag", "from": {"x": 10.3, "y": 11}, "to": {"ref": "e4"},
          "steps": 33, "hold_ms": 777}], VP)
    assert acts == [{"type": "drag", "from": {"x": 8, "y": 8}, "to": {"ref": "e4"},
                     "steps": 20, "hold_ms": 1000}]


@pytest.mark.parametrize("target,canonical", [
    ({"selector": "body", "x": 13, "y": 24}, {"selector": "body"}),
    ({"ref": "e4", "x": 13, "y": 24}, {"ref": "e4"}),
    ({"x": 13, "y": 24}, {"x": 16, "y": 24})])
def test_a_target_leaves_in_the_one_form_that_runs(target, canonical):
    """Review round 9 (EC6lN). A target with a selector and x/y was left
    as it came: not snapped and not counted as a coordinate target, while
    the scraper's drag took its x/y over the selector. Normalized, a target
    keeps only the form that runs: selector, else ref, else snapped x/y."""
    acts = urlpolicy.normalize_session_actions(
        [{"type": "drag", "from": dict(target), "to": dict(target)},
         {"type": "click", "target": dict(target)}], VP)
    assert [acts[0]["from"], acts[0]["to"], acts[1]["target"]] == [canonical] * 3


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "12", True, None])
def test_malformed_numbers_refused(bad):
    with pytest.raises(ValueError):
        urlpolicy.normalize_session_actions([{"type": "scroll", "dy": bad}], VP)


def _numbers(obj, key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _numbers(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _numbers(v, key)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield key, obj


def test_property_no_unsnapped_number_survives():
    rng = random.Random(1234)
    allowed = {
        "x": set(range(0, 1280, 8)), "y": set(range(0, 800, 8)),
        "dy": {s * 100 for s in range(-50, 51)}, "ms": set(urlpolicy.WAIT_STEPS),
        "timeout_ms": set(urlpolicy.TIMEOUT_STEPS), "steps": set(urlpolicy.DRAG_STEPS),
        "hold_ms": set(urlpolicy.HOLD_STEPS),
    }

    def f():
        return rng.choice([rng.uniform(-1e5, 1e5), rng.uniform(-3, 3), rng.randint(-10**6, 10**6)])

    for _ in range(300):
        acts = [
            {"type": "click", "target": {"x": f(), "y": f()}, "timeout_ms": abs(f())},
            {"type": "scroll", "dy": f()},
            {"type": "wait_ms", "ms": abs(f()) + 1},
            {"type": "drag", "from": {"x": f(), "y": f()}, "to": {"x": f(), "y": f()},
             "steps": abs(f()), "hold_ms": abs(f())},
            {"type": "hover", "target": {"x": f(), "y": f()}},
            {"type": "drag", "from": {"selector": "body", "x": f(), "y": f()},
             "to": {"ref": "e1", "x": f(), "y": f()}},
        ]
        snapped = urlpolicy.normalize_session_actions(acts, VP)
        for key, n in _numbers(snapped):
            assert n in allowed[key], (key, n)
            assert isinstance(n, int)
        # Idempotent: the scraper re-applies it.
        assert urlpolicy.normalize_session_actions(snapped, VP) == snapped


def test_intercept_snap():
    out = urlpolicy.normalize_intercept_actions([
        {"type": "wait_for_timeout_ms", "ms": 1234, "timeout_ms": 4321},
        {"type": "fill", "selector": "#q", "text": "x"},
    ])
    assert out[0] == {"type": "wait_for_timeout_ms", "ms": 1000, "timeout_ms": 5000}
    assert out[1] == {"type": "fill", "selector": "#q", "text": "x"}


def test_fixture_is_valid_json():
    json.loads((FIXTURES / "clasohlson_getSearchResults.json").read_text())
