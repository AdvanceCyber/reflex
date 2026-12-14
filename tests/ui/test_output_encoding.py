"""Output encoding of the operator pages (spec 5.10.2; QA ADV-WEB-20, ADV-BIND-19 page
part) [REQ-CISO-001, REQ-CISO-011].

AT-070 (encoding part): the REQ-CISO-001 fixture (``<script>``,
``"><img onerror>``, ``javascript:``, ``{{7*7}}``) and bidi and zero-width
variants in ``full_log``, ``rule.description``, ``agent.name`` and ``data.url``
render as escaped text only: no element or attribute comes from alert data, no
``on*`` attribute exists, every ``href`` and ``src`` is a fixed local path, the
template expression is not evaluated, and the templates hold no ``safe``
filter, ``Markup(`` or ``autoescape false`` (the Semgrep rule
``reflex-no-unescaped`` runs the same check in CI).
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from reflex.constants import TENANT_ZERO_ID
from reflex.domain.text import untrusted

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-070")]

TEMPLATES = Path(__file__).resolve().parents[2] / "src" / "reflex" / "web" / "templates"
PAYLOADS = ("<script>alert(1)</script>", '"><img src=x onerror=alert(2)>',
            "javascript:alert(3)", "{{7*7}}")
BIDI = "‮evil‬​hidden⁦x⁩﻿"
HREF_RE = re.compile(r"^(/pending|/ledger|/static/(reflex\.css|countdown\.js)|"
                     r"/(incidents|runs)/[0-9a-f-]{36})$")
ALLOWED_TAGS = {"html", "head", "meta", "title", "link", "script", "body", "header", "span",
                "nav", "a", "form", "input", "button", "main", *(f"h{n}" for n in (1, 2, 3)), "p", "dl",
                "dt", "dd", "section", "time", "table", "thead", "tbody", "tr", "th", "td",
                "details", "summary", "pre", "ul", "li", "label"}


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def parse(html: str) -> Collector:
    collector = Collector()
    collector.feed(html)
    return collector


def assert_inert(html: str) -> Collector:
    doc = parse(html)
    for tag, attrs in doc.tags:
        assert tag in ALLOWED_TAGS, tag
        assert not any(name.startswith("on") for name in attrs), (tag, attrs)
        assert "style" not in attrs, tag
        for name in ("href", "src", "action"):
            if name in attrs and not (tag == "form" and name == "action"):
                assert HREF_RE.match(attrs[name] or ""), (tag, name, attrs[name])
        if tag == "form":
            action = attrs.get("action") or ""
            assert re.fullmatch(r"/(logout|login|runs/[0-9a-f-]{36}/(approve|deny|rollback))",
                                action), action
        if tag == "script":
            assert attrs.get("src") == "/static/countdown.js"
    return doc


@pytest.fixture
async def hostile(operator):
    """A proposal whose alert carries the fixture in every alert-derived field."""
    text = " ".join(PAYLOADS) + " " + BIDI
    raw = {"rule": {"description": text}, "agent": {"name": text}, "full_log": text,
           "data": {"url": "javascript:alert(4)//" + PAYLOADS[1], "srcip": "198.18.0.10"}}
    ids = operator.insert_proposal(agent_name=text[:200], rule_description=text, raw=raw,
                                   enrichment={"greynoise": {"classification": PAYLOADS[0],
                                                             "name": PAYLOADS[1]}})
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, _token = await operator.signed_in("alice", password)
    return client, ids, text


async def test_pages_render_alert_data_as_inert_text(hostile):
    client, ids, text = hostile
    for path in ("/pending", f"/incidents/{ids['incident_id']}", f"/runs/{ids['run_id']}",
                 "/ledger"):
        response = await client.get(path)
        assert response.status_code == 200, path
        assert "<script>alert" not in response.text and "<img" not in response.text
        doc = assert_inert(response.text)
        joined = "".join(doc.text)
        assert "49" not in "".join(t for t in doc.text if "7*7" in t or "alert" in t)
        if path.startswith("/incidents"):
            assert "{{7*7}}" in joined  # shown literally, never evaluated
            assert "Alert text (unverified)" in joined


async def test_untrusted_fields_are_sanitised_on_the_incident_page(hostile):
    client, ids, text = hostile
    page = (await client.get(f"/incidents/{ids['incident_id']}")).text
    doc = parse(page)
    cells = "".join(doc.text)
    sanitised = untrusted(text, 160)
    assert sanitised in cells
    assert "‮" not in sanitised and "​" not in sanitised
    # Bidi and zero-width characters never reach a sanitised cell: the only
    # occurrences are inside the escaped raw-alert <pre> blocks.
    pre_free = re.sub(r"<pre>.*?</pre>", "", page, flags=re.S)
    for ch in ("‮", "‬", "​", "⁦", "⁩", "﻿"):
        assert ch not in pre_free


async def test_raw_alert_json_is_escaped_inside_pre(hostile):
    client, ids, _text = hostile
    page = (await client.get(f"/incidents/{ids['incident_id']}")).text
    blocks = re.findall(r"<pre>(.*?)</pre>", page, flags=re.S)
    assert blocks
    for block in blocks:
        assert "<" not in block and ">" not in block
        assert "&lt;script&gt;" in block or "&lt;img" in block


async def test_rollback_token_never_rendered(operator):
    """REQ-RB-008 page part: the run page has no field that could carry the token."""
    ids = operator.insert_proposal(state="active", approval="approved", affected_agents=("013",))
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, _ = await operator.signed_in("alice", password)
    page = (await client.get(f"/runs/{ids['run_id']}")).text
    assert "rollback_token" not in page and "token" not in page.lower().replace("csrf_token", "")


def test_templates_have_no_unescaped_output():
    banned = (re.compile(r"\|\s*safe\b"), re.compile(r"\bMarkup\s*\("),
              re.compile(r"\{%-?\s*autoescape\s+(false|False)\b"))
    files = sorted(TEMPLATES.glob("*.html"))
    assert {f.name for f in files} == {"base.html", "login.html", "pending.html",
                                       "incident.html", "run.html", "ledger.html", "error.html"}
    for path in files:
        source = path.read_text(encoding="utf-8")
        for pattern in banned:
            assert not pattern.search(source), (path.name, pattern.pattern)
        assert "style=" not in source and "<script>" not in source
        assert not re.search(r"\son[a-z]+=", source)


def test_environment_autoescapes():
    from reflex.web.routes_operator import templates

    assert templates.autoescape("x.html") is True
    rendered = templates.from_string("{{ v }}").render(v="<b>")
    assert rendered == "&lt;b&gt;"
