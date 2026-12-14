"""Telegram Bot API client (spec 6.1) [REQ-TG-001, REQ-CISO-012, REQ-CISO-013, REQ-SEC-016].

:class:`BotClient` is the only code that talks to the Bot API:

- one ``httpx.AsyncClient(follow_redirects=False, timeout=httpx.Timeout(10.0,
  read=10.0))``; ``getUpdates`` uses ``read=40.0`` (long-poll timeout 30 s plus
  margin);
- URL ``f"{api_base}/bot{token}/{method}"``, JSON body, ``POST`` for every
  method;
- the token appears only in that URL string inside this class. It is never
  logged, never put in an exception message and never returned. Transport
  exceptions are re-raised as :class:`TelegramTransportError` carrying the
  exception class name only, with the original exception suppressed, because
  httpx exceptions hold the request (and so the URL with the token);
- every error is logged as ``telegram_error method=<m> status=<http status>
  description=<Telegram description, truncated to 200>``; transport errors log
  their class name only;
- responses are parsed only for ``ok``, ``result``, ``error_code``,
  ``description`` and ``parameters.retry_after``.

The root redaction filter of :mod:`reflex.logs` also replaces anything shaped
like ``bot<id>:<secret>`` in every log line, and :func:`reflex.logs.configure`
keeps the ``httpx`` and ``httpcore`` loggers at ``WARNING`` (their request lines
carry the URL).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any, Final

import httpx

from reflex import logs

log = logging.getLogger("reflex.telegram")

DEFAULT_TIMEOUT: Final = httpx.Timeout(10.0, read=10.0)
LONG_POLL_READ_S: Final = 40.0  # getUpdates: 30 s long-poll plus margin
DESCRIPTION_LIMIT: Final = 200


class TelegramError(Exception):
    """A Bot API call failed. Never carries the token."""

    def __init__(self, method: str, status: int, description: str,
                 retry_after: int | None = None) -> None:
        self.method = method
        self.status = status
        self.description = description[:DESCRIPTION_LIMIT]
        self.retry_after = retry_after
        super().__init__(f"telegram {method} failed: status={status} {self.description}")


class TelegramApiError(TelegramError):
    """Telegram answered with ``ok: false`` (or a non-JSON / non-2xx response)."""


class TelegramTransportError(TelegramError):
    """Connect error, timeout or another transport failure: class name only."""

    def __init__(self, method: str, error_class: str) -> None:
        self.error_class = error_class
        super().__init__(method, 0, error_class)


def _retry_after(body: Mapping[str, Any]) -> int | None:
    params = body.get("parameters")
    if isinstance(params, Mapping):
        value = params.get("retry_after")
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None


class BotClient:
    """One bot token, one HTTP client. ``transport`` lets tests mount the mock Bot API."""

    def __init__(self, token: str, api_base: str, *,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        if not token or any(c.isspace() for c in token):
            raise ValueError("telegram bot token is empty or malformed")
        self.__token = token
        self._api_base = api_base.rstrip("/")
        self._http = httpx.AsyncClient(follow_redirects=False, timeout=DEFAULT_TIMEOUT,
                                       transport=transport)

    def __repr__(self) -> str:  # never show the token
        return f"BotClient(api_base={self._api_base!r})"

    async def aclose(self) -> None:
        await self._http.aclose()

    async def call(self, method: str, payload: Mapping[str, Any] | None = None, *,
                   read_timeout: float | None = None) -> Any:
        """``POST`` one method; the ``result`` on success, else :class:`TelegramError`."""
        url = f"{self._api_base}/bot{self.__token}/{method}"
        timeout = DEFAULT_TIMEOUT if read_timeout is None \
            else httpx.Timeout(10.0, read=read_timeout)
        try:
            response = await self._http.post(url, json=dict(payload or {}), timeout=timeout)
        except httpx.HTTPError as exc:
            error_class = type(exc).__name__
            logs.log_event(log, "telegram_error", logging.ERROR, method=method, status=0,
                           description=error_class)
            raise TelegramTransportError(method, error_class) from None
        status = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, Mapping):
            description = "redirect not followed" if response.is_redirect else "non-JSON response"
            logs.log_event(log, "telegram_error", logging.ERROR, method=method, status=status,
                           description=description)
            raise TelegramApiError(method, status, description)
        if body.get("ok") is True and 200 <= status <= 299:
            return body.get("result")
        raw = body.get("description")
        description = (raw if isinstance(raw, str) else "")[:DESCRIPTION_LIMIT]
        code = body.get("error_code")
        if isinstance(code, int) and not isinstance(code, bool) and status < 400:
            status = code
        logs.log_event(log, "telegram_error", logging.ERROR, method=method, status=status,
                       description=description)
        raise TelegramApiError(method, status, description, _retry_after(body))

    # -- methods ---------------------------------------------------------------
    async def get_me(self) -> Any:
        return await self.call("getMe")

    async def get_webhook_info(self) -> Any:
        return await self.call("getWebhookInfo")

    async def get_chat(self, chat_id: int) -> Any:
        return await self.call("getChat", {"chat_id": chat_id})

    async def get_updates(self, offset: int, *, timeout: int = 30, limit: int = 100,
                          read_timeout: float = LONG_POLL_READ_S) -> Any:
        return await self.call("getUpdates", {
            "offset": offset, "timeout": timeout, "limit": limit,
            "allowed_updates": ["callback_query", "message"],
        }, read_timeout=read_timeout)

    async def send_message(self, payload: Mapping[str, Any]) -> Any:
        return await self.call("sendMessage", payload)

    async def edit_message_text(self, payload: Mapping[str, Any]) -> Any:
        return await self.call("editMessageText", payload)

    async def answer_callback_query(self, callback_query_id: str, text: str) -> Any:
        return await self.call("answerCallbackQuery", {
            "callback_query_id": callback_query_id, "text": text, "show_alert": False})
