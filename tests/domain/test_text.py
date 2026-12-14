"""The untrusted-text sanitiser and display formats (spec 6.6, 5.10.2)
[REQ-CISO-011, REQ-CISO-001].

Unit cases for :func:`reflex.domain.text.untrusted` (NFC, control, bidi and
zero-width removal, defanging, truncation) and the duration and time formats.
The Telegram cases of AT-075 are WP-17's.
"""

from __future__ import annotations

import datetime as dt

import pytest

from reflex.domain.text import format_duration, format_utc, untrusted


def test_controls_bidi_and_zero_width_are_removed():
    text = "a\x00b\r\nc\x7fd\x85e‮f⁦g⁩h​i‏j⁠k﻿l"
    assert untrusted(text) == "abcdefghijkl"


def test_nfc_normalisation():
    assert untrusted("é") == "é"


@pytest.mark.parametrize("raw,expected", [
    ("http://evil.example/x", "hxxp[://]evil[.]example/x"),
    ("HTTPS://Evil.Example", "HxxPS[://]Evil[.]Example"),
    ("visit www.evil.co.uk now", "visit www[.]evil[.]co[.]uk now"),
    ("from 203.0.113.9 port 22", "from 203[.]0[.]113[.]9 port 22"),
    ("ftp://host.tld", "ftp[://]host[.]tld"),
    ("end of sentence. Next", "end of sentence. Next"),
    ("xhttp stays", "xhttp stays"),
])
def test_defanging(raw, expected):
    assert untrusted(raw) == expected


def test_truncation_appends_ellipsis_only_when_cut():
    assert untrusted("a" * 160) == "a" * 160
    assert untrusted("a" * 161) == "a" * 160 + "…"
    assert untrusted("abcdef", limit=3) == "abc…"
    assert untrusted(None) == ""
    with pytest.raises(ValueError):
        untrusted("x", limit=0)


def test_markup_is_left_for_the_template_to_escape():
    assert untrusted("<script>{{7*7}}</script>") == "<script>{{7*7}}</script>"


@pytest.mark.parametrize("seconds,expected", [
    (3600, "1h 00m"), (86400, "24h 00m"), (5400, "1h 30m"), (120, "2m 00s"), (59, "0m 59s"),
    (-5, "0m 00s"),
])
def test_format_duration(seconds, expected):
    assert format_duration(seconds) == expected


def test_format_utc():
    when = dt.datetime(2026, 12, 13, 9, 41, 7, 123456, tzinfo=dt.timezone(dt.timedelta(hours=2)))
    assert format_utc(when) == "2026-12-13 07:41:07 UTC"
    assert format_utc(None) == ""
    with pytest.raises(ValueError):
        format_utc(dt.datetime(2026, 1, 1))
