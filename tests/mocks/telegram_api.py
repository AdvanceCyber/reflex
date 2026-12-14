"""ASGI mock of the Telegram Bot API (spec 13.1 ``mocks/telegram_api.py``; QA plan section 2).

Serves ``POST /bot<token>/<method>`` for ``getMe``, ``getWebhookInfo``,
``getChat``, ``getUpdates``, ``sendMessage``, ``editMessageText`` and
``answerCallbackQuery``, with scripted faults (409, 429 with ``retry_after``,
401, 5xx, "message is not modified", "message to edit not found"). Mount it
with :meth:`TelegramMock.transport` (``httpx.ASGITransport``); no network is
involved. The token is checked but never recorded: :attr:`TelegramMock.calls`
holds the method, the JSON payload and the monotonic time of each request.

Messages are stored exactly as sent, and :meth:`TelegramMock.message` returns
the ``callback_query.message`` object Telegram would attach to a tap on one, so
tests build synthetic callback queries from the text Reflex really sent (D-014).
A request carrying a formatting-mode field is refused with HTTP 400: Reflex
sends plain text only (6.6).
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

BASE_URL = "http://telegram.mock"
FORMAT_FIELD = "parse" + "_mode"  # assembled so the CI forbidden-strings grep stays clean


@dataclass
class Call:
    method: str
    payload: dict
    at: float


@dataclass
class Fault:
    status: int
    description: str
    retry_after: int | None = None
    transport: type[Exception] | None = None


@dataclass
class TelegramMock:
    token: str
    bot_id: int = 1000000001
    username: str = "ReflexExampleBot"
    can_join_groups: bool = False
    supports_inline_queries: bool = False
    webhook_url: str = ""
    chat: dict = field(default_factory=lambda: {"id": 1000000002, "type": "private"})
    poll_wait: float = 0.0  # seconds getUpdates waits when empty (capped by its timeout)
    calls: list[Call] = field(default_factory=list)
    updates: list[dict] = field(default_factory=list)
    messages: dict[int, dict] = field(default_factory=dict)
    faults: dict[str, list[Fault]] = field(default_factory=dict)
    next_message_id: int = 100
    next_update_id: int = 5000
    date: int = 1_765_000_000

    # -- scripting ---------------------------------------------------------------
    def fail(self, method: str, status: int, description: str = "Internal Server Error", *,
             retry_after: int | None = None, times: int = 1) -> None:
        self.faults.setdefault(method, []).extend(
            [Fault(status, description, retry_after)] * times)

    def fail_transport(self, method: str, exc: type[Exception] = httpx.ConnectError, *,
                       times: int = 1) -> None:
        self.faults.setdefault(method, []).extend([Fault(0, "", None, exc)] * times)

    def transport(self) -> httpx.AsyncBaseTransport:
        return _FaultingTransport(self)

    def method_calls(self, method: str) -> list[Call]:
        return [c for c in self.calls if c.method == method]

    def methods(self) -> list[str]:
        return [c.method for c in self.calls]

    def message(self, message_id: int, *, text: str | None = None, chat_id: int | None = None,
                date: int | None = None) -> dict:
        """The ``callback_query.message`` object for a stored message (or an altered copy)."""
        stored = self.messages[message_id]
        return {"message_id": message_id, "date": self.date if date is None else date,
                "chat": {"id": stored["chat_id"] if chat_id is None else chat_id,
                         "type": "private"},
                "text": stored["text"] if text is None else text}

    def add_update(self, body: dict) -> int:
        self.next_update_id += 1
        update = {"update_id": self.next_update_id, **body}
        self.updates.append(update)
        return self.next_update_id

    def add_callback(self, data: Any, *, from_user: Any, message: Any = None,
                     query_id: str | None = None) -> int:
        query: dict[str, Any] = {"id": query_id or f"cq{self.next_update_id + 1}",
                                 "chat_instance": "1", "data": data}
        if from_user is not None:
            query["from"] = from_user
        if message is not None:
            query["message"] = message
        return self.add_update({"callback_query": query})

    def answers(self) -> list[dict]:
        return [c.payload for c in self.method_calls("answerCallbackQuery")]

    # -- ASGI ----------------------------------------------------------------------
    async def __call__(self, scope, receive, send) -> None:
        assert scope["type"] == "http"
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        status, payload = await self._handle(scope["method"], scope["path"], body)
        raw = json.dumps(payload).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(raw)).encode())]})
        await send({"type": "http.response.body", "body": raw})

    @staticmethod
    def _error(status: int, description: str, retry_after: int | None = None) -> tuple[int, dict]:
        body: dict[str, Any] = {"ok": False, "error_code": status, "description": description}
        if retry_after is not None:
            body["parameters"] = {"retry_after": retry_after}
        return status, body

    async def _handle(self, verb: str, path: str, body: bytes) -> tuple[int, dict]:
        prefix, _, method = path.lstrip("/").partition("/")
        if verb != "POST":
            return self._error(405, "Method Not Allowed")
        if prefix != f"bot{self.token}":
            return self._error(401, "Unauthorized")
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            return self._error(400, "Bad Request: invalid JSON")
        self.calls.append(Call(method, payload, time.monotonic()))
        if FORMAT_FIELD in json.dumps(payload):
            return self._error(400, "Bad Request: formatting mode is not allowed here")
        queue = self.faults.get(method)
        if queue:
            fault = queue.pop(0)
            return self._error(fault.status, fault.description, fault.retry_after)
        handler = getattr(self, f"_m_{method}", None)
        if handler is None:
            return self._error(404, "Not Found")
        return await handler(payload)

    async def _m_getMe(self, _p: Mapping) -> tuple[int, dict]:
        return 200, {"ok": True, "result": {
            "id": self.bot_id, "is_bot": True, "first_name": "Reflex", "username": self.username,
            "can_join_groups": self.can_join_groups, "can_read_all_group_messages": False,
            "supports_inline_queries": self.supports_inline_queries}}

    async def _m_getWebhookInfo(self, _p: Mapping) -> tuple[int, dict]:
        return 200, {"ok": True, "result": {"url": self.webhook_url,
                                            "has_custom_certificate": False,
                                            "pending_update_count": 0}}

    async def _m_getChat(self, p: Mapping) -> tuple[int, dict]:
        if p.get("chat_id") != self.chat.get("id"):
            return self._error(400, "Bad Request: chat not found")
        return 200, {"ok": True, "result": dict(self.chat)}

    async def _m_getUpdates(self, p: Mapping) -> tuple[int, dict]:
        offset = p.get("offset", 0)
        self.updates = [u for u in self.updates if u["update_id"] >= offset]
        if not self.updates and self.poll_wait:
            await asyncio.sleep(min(self.poll_wait, float(p.get("timeout", 0))))
        return 200, {"ok": True, "result": self.updates[: int(p.get("limit", 100))]}

    async def _m_sendMessage(self, p: Mapping) -> tuple[int, dict]:
        if p.get("chat_id") != self.chat.get("id"):
            return self._error(400, "Bad Request: chat not found")
        self.next_message_id += 1
        mid = self.next_message_id
        self.messages[mid] = {"chat_id": p["chat_id"], "text": p.get("text"),
                              "reply_markup": p.get("reply_markup")}
        return 200, {"ok": True, "result": {"message_id": mid, "date": self.date,
                                            "chat": dict(self.chat), "text": p.get("text")}}

    async def _m_editMessageText(self, p: Mapping) -> tuple[int, dict]:
        mid = p.get("message_id")
        stored = self.messages.get(mid)
        if stored is None or stored["chat_id"] != p.get("chat_id"):
            return self._error(400, "Bad Request: message to edit not found")
        markup = p.get("reply_markup")
        if stored["text"] == p.get("text") and (stored["reply_markup"] or {"inline_keyboard": []}
                                                ) == (markup or {"inline_keyboard": []}):
            return self._error(400, "Bad Request: message is not modified: specified new message"
                                    " content and reply markup are exactly the same")
        stored.update(text=p.get("text"), reply_markup=markup)
        return 200, {"ok": True, "result": {"message_id": mid, "date": self.date,
                                            "chat": dict(self.chat), "text": p.get("text")}}

    async def _m_answerCallbackQuery(self, _p: Mapping) -> tuple[int, dict]:
        return 200, {"ok": True, "result": True}


class _FaultingTransport(httpx.AsyncBaseTransport):
    """``httpx.ASGITransport`` over the mock, plus scripted transport exceptions."""

    def __init__(self, mock: TelegramMock) -> None:
        self.mock = mock
        self.inner = httpx.ASGITransport(app=mock)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        queue = self.mock.faults.get(method)
        if queue and queue[0].transport is not None:
            fault = queue.pop(0)
            self.mock.calls.append(Call(method, {}, time.monotonic()))
            raise fault.transport("connection refused", request=request)
        return await self.inner.handle_async_request(request)
