"""respx routes for the Wazuh host's nginx listener on 8471 (spec 13.1 ``mocks/n8n_engine.py``).

:class:`EngineMock` answers ``POST <base>/webhook/reflex-p1-act`` (and the
rollback path) from a script of responses, one per request: an ``int`` status
(202 gets the n8n "202 accepted" body unless a body is given), a ``(status,
body)`` pair, or an exception instance (``httpx.ConnectError``,
``httpx.ReadTimeout``) for network errors and stalls. After the script runs
out, the last entry repeats. Every request is recorded with its headers and
body; ``on_request`` runs first, so a test can look at the database at the
moment the request arrives (for example that the nonce row already exists).
``on_request`` may be a coroutine function: it is awaited before the response,
so a test can make the real engine claim while the dispatch request is open.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
import respx

BASE_URL = "http://100.64.0.20:8471"
ACT_PATH = "/webhook/reflex-p1-act"
ROLLBACK_PATH = "/webhook/reflex-p1-rollback"
ACCEPTED = json.dumps({"status": "accepted"}).encode()


@dataclass
class Recorded:
    method: str
    url: str
    headers: dict[str, str]
    body: bytes

    @property
    def bearer(self) -> str:
        scheme, _, value = self.headers.get("authorization", "").partition(" ")
        assert scheme == "Bearer", "no Bearer authorization header"
        return value


@dataclass
class EngineMock:
    script: Sequence[Any] = (202,)
    on_request: Callable[[Recorded], None | Awaitable[None]] | None = None
    base_url: str = BASE_URL
    requests: list[Recorded] = field(default_factory=list)
    _router: Any = None

    async def _respond(self, request: httpx.Request) -> httpx.Response:
        recorded = Recorded(request.method, str(request.url),
                            {k.lower(): v for k, v in request.headers.items()},
                            request.content)
        self.requests.append(recorded)
        if self.on_request is not None:
            result = self.on_request(recorded)
            if inspect.isawaitable(result):
                await result
        index = min(len(self.requests), len(self.script)) - 1
        entry = self.script[index]
        if isinstance(entry, BaseException):
            raise entry
        if isinstance(entry, tuple):
            status, body = entry
        else:
            status, body = entry, (ACCEPTED if entry == 202 else b"")
        headers = {"content-type": "application/json"} if body else {}
        if 300 <= status <= 399:
            headers["location"] = "http://evil.example/steal"
        return httpx.Response(status, content=body, headers=headers)

    def __enter__(self) -> EngineMock:
        self._router = respx.mock(base_url=self.base_url, assert_all_called=False,
                                  assert_all_mocked=True)
        router = self._router.__enter__()
        router.post(ACT_PATH).mock(side_effect=self._respond)
        router.post(ROLLBACK_PATH).mock(side_effect=self._respond)
        return self

    def __exit__(self, *exc: object) -> None:
        self._router.__exit__(*exc)
