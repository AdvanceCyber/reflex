"""Request models (spec 5.4.3) [REQ-INTAKE-003, REQ-SEC-012, REQ-CISO-019].

``WazuhAlert`` validates the fields Reflex stores from one Wazuh integrator
alert; every other field is kept (``extra="allow"``) and stored in
``alerts.raw``. Types are strict: a number is not a string and a string is not
a number. Pattern checks use ``re.fullmatch`` so a trailing newline never
passes. ``data.srcip`` is not validated here; it never rejects an alert
(:mod:`reflex.domain.ip`).

The ``id`` and ``timestamp`` forms were confirmed on a Wazuh 4.x manager by check
P-02.2 (``1797174609.2253669``, ``2026-12-13T15:10:09.860+0000``).
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Annotated, Final

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictInt, StrictStr

from reflex.constants import AGENT_ID_RE

ALERT_ID_RE: Final = re.compile(r"[0-9]{1,20}(\.[0-9]{1,20})?")
RULE_ID_RE: Final = re.compile(r"[0-9]{1,6}")
TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%S.%f%z"
_TIMESTAMP_SHAPE: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,6}([+-][0-9]{4}|Z)"
)


def _pattern(regex: re.Pattern[str], what: str):
    def check(value: str) -> str:
        if not regex.fullmatch(value):
            raise ValueError(f"{what} has the wrong form")
        return value

    return check


def parse_wazuh_timestamp(value: str) -> dt.datetime:
    """Parse ``%Y-%m-%dT%H:%M:%S.%f%z`` (or a trailing ``Z``) to an aware UTC datetime."""
    if not _TIMESTAMP_SHAPE.fullmatch(value):
        raise ValueError("timestamp has the wrong form")
    text = value[:-1] + "+0000" if value.endswith("Z") else value
    parsed = dt.datetime.strptime(text, TIMESTAMP_FORMAT)
    return parsed.astimezone(dt.UTC)


def _timestamp(value: str) -> str:
    parse_wazuh_timestamp(value)
    return value


AlertId = Annotated[StrictStr, AfterValidator(_pattern(ALERT_ID_RE, "id"))]
RuleId = Annotated[StrictStr, AfterValidator(_pattern(RULE_ID_RE, "rule.id"))]
AgentId = Annotated[StrictStr, AfterValidator(_pattern(AGENT_ID_RE, "agent.id"))]
Timestamp = Annotated[StrictStr, AfterValidator(_timestamp)]


class _Open(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)


class Rule(_Open):
    id: RuleId
    level: Annotated[StrictInt, Field(ge=0, le=16)]
    description: Annotated[StrictStr, Field(min_length=1, max_length=4096)]


class Agent(_Open):
    id: AgentId
    name: Annotated[StrictStr, Field(min_length=1, max_length=256)]


class Manager(_Open):
    name: Annotated[StrictStr, Field(min_length=1, max_length=256)]


class WazuhAlert(_Open):
    """One Wazuh alert as sent by ``custom-reflex`` (5.4.3)."""

    id: AlertId
    timestamp: Timestamp
    rule: Rule
    agent: Agent
    manager: Manager

    @property
    def wazuh_timestamp(self) -> dt.datetime:
        """``timestamp`` in UTC (stored as ``alerts.wazuh_timestamp``)."""
        return parse_wazuh_timestamp(self.timestamp)
