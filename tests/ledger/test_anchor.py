"""Anchor line format and the ``verify --anchors`` file parser (spec 3.7, 6.8, 12.7).

[REQ-CISO-022]. The writer's line format round-trips through the parser;
anything that is not an anchor line, and two different hashes for one seq,
are refused rather than skipped.
"""

from __future__ import annotations

import datetime as dt

import pytest

from reflex.ledger.anchor import (
    Anchor,
    AnchorFileError,
    format_anchor_line,
    load_anchors,
    parse_anchor_line,
    parse_anchor_lines,
)

pytestmark = pytest.mark.at("AT-015")

AT = dt.datetime(2026, 12, 14, 3, 5, 0, 123456, tzinfo=dt.UTC)
H = bytes(range(32))


def test_format_matches_the_spec_line():
    line = format_anchor_line(1412, H, AT)
    assert line == f"reflex-anchor seq=1412 hash={H.hex()} at=2026-12-14T03:05:00.123456Z"
    assert parse_anchor_line(line) == Anchor(1412, H, "2026-12-14T03:05:00.123456Z")


def test_file_round_trip(tmp_path):
    path = tmp_path / "anchors.txt"
    path.write_text("\n".join([format_anchor_line(0, bytes(32), AT), "",
                               format_anchor_line(7, H, AT), format_anchor_line(7, H, AT)]) + "\n",
                    encoding="utf-8")
    anchors = load_anchors(path)
    assert sorted(anchors) == [0, 7]
    assert anchors[7].hash == H


@pytest.mark.parametrize("line", [
    "reflex-anchor seq=7 hash=ABCDEF at=2026-12-14T03:05:00.123456Z",
    f"reflex-anchor seq=7 hash={H.hex().upper()} at=2026-12-14T03:05:00.123456Z",
    f"reflex-anchor seq=07 hash={H.hex()} at=2026-12-14T03:05:00.123456Z",
    f"reflex-anchor seq=-1 hash={H.hex()} at=2026-12-14T03:05:00.123456Z",
    f"reflex-anchor seq=7 hash={H.hex()} at=2026-12-14T03:05:00Z",
    f"reflex-anchor seq=7 hash={H.hex()} at=2026-13-40T03:05:00.123456Z",
    f"x reflex-anchor seq=7 hash={H.hex()} at=2026-12-14T03:05:00.123456Z",
    f"reflex-anchor seq=7 hash={H.hex()} at=2026-12-14T03:05:00.123456Z trailing",
    "Reflex ledger anchor: seq=7",
])
def test_malformed_lines_are_refused(line):
    with pytest.raises(AnchorFileError):
        parse_anchor_lines([line])


def test_conflicting_hashes_for_one_seq_are_refused():
    lines = [format_anchor_line(7, H, AT), format_anchor_line(7, bytes(32), AT)]
    with pytest.raises(AnchorFileError, match="two hashes"):
        parse_anchor_lines(lines)


def test_missing_file_is_an_anchor_error(tmp_path):
    with pytest.raises(AnchorFileError):
        load_anchors(tmp_path / "absent.txt")


def test_format_refuses_bad_input():
    with pytest.raises(ValueError):
        format_anchor_line(-1, H, AT)
    with pytest.raises(ValueError):
        format_anchor_line(1, b"short", AT)
