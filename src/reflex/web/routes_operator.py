"""Operator pages, sign-in and operator API (spec 5.2, 5.9, 5.10, 5.11) [REQ-UI-001,
REQ-UI-002, REQ-UI-004, REQ-SEC-005, REQ-SEC-006, REQ-CISO-001, REQ-CISO-002,
REQ-CISO-019, REQ-CISO-020, REQ-LED-006, REQ-DATA-002].

Routes mounted only in ``operator_app`` (port 8472):

- ``GET /login``, ``POST /login``, ``POST /logout`` (5.9.3, 5.9.4);
- ``GET /``, ``GET /pending``, ``GET /incidents/{id}``, ``GET /runs/{id}``,
  ``GET /ledger`` (5.10.3), rendered with Jinja2 autoescape and never the
  ``safe`` filter; alert-derived strings pass through
  :func:`reflex.domain.text.untrusted`;
- ``GET /api/v1/status`` (5.8.1) and ``GET``/``POST /api/v1/ledger/verify`` (5.11).

The approve, deny and rollback forms are rendered here (5.10.3). The approve
and deny ``POST`` handlers (5.10.4) call :func:`reflex.services.decisions.decide`
(WP-13); the rollback handler calls :func:`reflex.services.rollback.request_rollback`
(WP-16).

Every query is filtered by the tenants the user holds a role in, and page
access to an object follows 5.10.1: unknown object 404, no role in its
tenant 403. Loading a page never runs a ledger verify `[REQ-UI-004]`.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import urllib.parse
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import jinja2
import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from psycopg import sql
from psycopg.rows import dict_row

from reflex import logs
from reflex.constants import (
    APPROVAL_APPROVED,
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_PENDING,
    DECISION_APPROVE,
    DECISION_DENY,
    EV_PROPOSAL_SKIPPED,
    RUN_ACTIVE,
    RUN_CALLBACK_TIMEOUT,
    RUN_FAILED,
    RUN_ROLLBACK_FAILED,
)
from reflex.domain.text import format_duration, format_utc, untrusted
from reflex.ledger.append import LedgerAppendError
from reflex.ledger.verify import notify_append_failure_async
from reflex.services import decisions, rollback, status
from reflex.services.clock import now_sql
from reflex.web import auth
from reflex.web.common import (
    FORBIDDEN,
    PAYLOAD_TOO_LARGE,
    UNAUTHORIZED,
    content_length,
    error_response,
    peer,
    read_body_capped,
    request_id_of,
)

if TYPE_CHECKING:
    from reflex.web.operator_app import OperatorContext

log = logging.getLogger("reflex.web.operator")

TEMPLATES_DIR: Final = Path(__file__).resolve().parent / "templates"
STATIC_DIR: Final = Path(__file__).resolve().parent / "static"

FORM_LIMIT: Final = 8 * 1024
VERIFY_BODY_LIMIT: Final = 1024
VERIFY_INTERVAL_S: Final = 600
FORM_CONTENT_TYPE: Final = "application/x-www-form-urlencoded"
MAX_FORM_FIELDS: Final = 16
ALERTS_PER_INCIDENT: Final = 200
LEDGER_PAGE_ROWS: Final = 50
SKIPPED_PER_INCIDENT: Final = 50
PENDING_ROWS_MAX: Final = 500
HISTORY_DAYS: Final = 7
SINGLE_ALERT_WINDOW_S: Final = 600
ALERT_TEXT_LIMIT: Final = 160
AGENT_NAME_LIMIT: Final = 64
ENRICHMENT_NAME_LIMIT: Final = 40

ERROR_TEXT: Final = {
    400: "Bad request.",
    401: "Invalid credentials.",
    403: "Not allowed.",
    404: "Not found.",
    429: "Too many attempts. Try again later.",
}
ROLLBACK_STATES: Final = frozenset({RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_ROLLBACK_FAILED})
NOT_APPROVER_TEXT: Final = "You are not an approver for this tenant"
ALLOWLIST_PASSED_TEXT: Final = "Not on the built-in, tenant or critical_infra allowlist"
LEDGER_HINT: Final = ("Request a full verify with reflex ledger verify, or POST"
                      " /api/v1/ledger/verify.")

ROTATED_COOKIE_STATE: Final = "reflex_rotated_cookie"

router = APIRouter()


# --------------------------------------------------------------------------
# Templates (5.10.2)
# --------------------------------------------------------------------------
def _pretty(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str)


def _datetime_attr(value: dt.datetime | None) -> str:
    """``YYYY-MM-DDTHH:MM:SSZ`` for a ``<time datetime>`` attribute (server-generated only)."""
    return "" if value is None else value.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_environment() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=jinja2.select_autoescape(["html"], default=True),
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update(utc=format_utc, datetime_attr=_datetime_attr, untrusted=untrusted,
                       duration=format_duration, pretty=_pretty)
    return env


templates: Final = build_environment()


def ctx_of(request: Request) -> OperatorContext:
    return request.app.state.operator


def render(request: Request, name: str, status_code: int = 200,
           principal: auth.Principal | None = None,
           headers: dict[str, str] | None = None, **values: Any) -> HTMLResponse:
    """Render ``name`` with the signed-in user (if any) and that request's CSRF token."""
    ctx = ctx_of(request)
    csrf = principal.csrf(ctx.session_secret) if principal is not None else ""
    body = templates.get_template(name).render(principal=principal, csrf_token=csrf, **values)
    return HTMLResponse(body, status_code=status_code, headers=headers)


def error_body(status_code: int, request_id: str, outcome: str | None = None) -> str:
    """The error page: status and one fixed sentence; never any request input (5.10.3)."""
    if status_code == 500:
        sentence = f"Internal error. Request ID {request_id}."
    elif status_code in (409, 503) and outcome is not None:
        sentence = outcome
    else:
        sentence = ERROR_TEXT.get(status_code, ERROR_TEXT[400])
    return templates.get_template("error.html").render(
        principal=None, csrf_token="", status_code=status_code, sentence=sentence)


def error_page(request: Request, status_code: int, *, outcome: str | None = None,
               headers: dict[str, str] | None = None) -> HTMLResponse:
    return HTMLResponse(error_body(status_code, request_id_of(request), outcome),
                        status_code=status_code, headers=headers)


def see_other(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303)


# --------------------------------------------------------------------------
# Request helpers
# --------------------------------------------------------------------------
async def read_form(request: Request, limit: int = FORM_LIMIT) -> dict[str, str] | None:
    """Parse an urlencoded body of at most ``limit`` bytes; ``None`` on any fault (400)."""
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != FORM_CONTENT_TYPE:
        return None
    declared = content_length(request)
    if declared is not None and declared > limit:
        return None
    body = await read_body_capped(request, limit)
    if body is None:
        return None
    try:
        pairs = urllib.parse.parse_qsl(body.decode("ascii"), keep_blank_values=True,
                                       max_num_fields=MAX_FORM_FIELDS, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    form: dict[str, str] = {}
    for key, value in pairs:
        if key in form:
            return None
        form[key] = value
    return form


async def current_principal(request: Request) -> auth.Principal | None:
    """Load the session named by ``reflex_op_sid`` (5.9.1 step 4, 5.9.2)."""
    ctx = ctx_of(request)
    raw = request.cookies.get(auth.SESSION_COOKIE)
    if not raw:
        return None
    async with ctx.db().connection() as conn:
        principal = await auth.load_session(conn, ctx.session_secret, raw,
                                            test_mode=ctx.settings.test_mode)
    if principal is not None and principal.rotated:
        # Emitted on whatever response this request ends with, errors included
        # (operator_app.PageGuardMiddleware), so the browser never keeps the revoked row.
        request.scope.setdefault("state", {})[ROTATED_COOKIE_STATE] = \
            auth.session_cookie(principal.raw_session)
    return principal


def login_redirect(request: Request) -> RedirectResponse:
    """No session on a page route: 303 ``/login?next=<url-encoded path>`` (5.10.1)."""
    return see_other("/login?next=" + urllib.parse.quote(request.url.path, safe=""))


def parse_uuid(value: str) -> str | None:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _forbidden_json() -> JSONResponse:
    return error_response(403, FORBIDDEN)


def _csrf_refused(request: Request, route: str) -> None:
    ctx_of(request).sampler.record_failure(route, "csrf", peer(request))


def _sql(text: str, request: Request) -> sql.Composed:
    return sql.SQL(text).format(now=now_sql(ctx_of(request).settings.test_mode))


# --------------------------------------------------------------------------
# Sign-in and sign-out (5.9.3, 5.9.4)
# --------------------------------------------------------------------------
@router.get("/login")
async def login_form(request: Request) -> HTMLResponse:
    ctx = ctx_of(request)
    nonce, token = auth.new_login_token(ctx.session_secret, now=ctx.clock())
    next_value = auth.safe_next(request.query_params.get("next"))
    response = render(request, "login.html", login_csrf=token, next_value=next_value or "")
    response.headers.append("set-cookie", auth.login_cookie(nonce))
    return response


@router.post("/login")
async def login_submit(request: Request) -> Response:
    ctx = ctx_of(request)
    source = peer(request)
    form = await read_form(request)
    if form is None:
        return error_page(request, 400)
    if not auth.login_token_valid(ctx.session_secret, request.cookies.get(auth.LOGIN_COOKIE),
                                  form.get(auth.LOGIN_CSRF_FIELD), now=ctx.clock()):
        ctx.sampler.record_failure("/login", "login_csrf", source)
        return error_page(request, 403)
    username = form.get("username", "")
    password = form.get("password")
    if (not username or len(username) > auth.USERNAME_MAX or password is None
            or len(password) > auth.PASSWORD_MAX):
        return error_page(request, 400)
    retry_after = ctx.throttle.retry_after(source)
    if retry_after is not None:
        ctx.sampler.record_failure("/login", "source_limited", source)
        return error_page(request, 429, headers={"Retry-After": str(retry_after)})
    async with ctx.db().connection() as conn:
        result = await auth.sign_in(conn, ctx.verifier, ctx.session_secret,
                                    username=username, password=password,
                                    previous_cookie=request.cookies.get(auth.SESSION_COOKIE),
                                    test_mode=ctx.settings.test_mode)
    if not result.ok:
        ctx.throttle.record_failure(source)
        ctx.sampler.record_failure("/login", "invalid_credentials", source)
        return error_page(request, 401)
    logs.log_event(log, "sign_in", user_id=result.user_id or "", peer=source)
    next_value = form.get("next") or None
    response = see_other(auth.landing(next_value))
    assert result.raw_session is not None
    response.headers.append("set-cookie", auth.session_cookie(result.raw_session))
    response.headers.append("set-cookie", auth.clear_login_cookie())
    return response


@router.post("/logout")
async def logout(request: Request) -> Response:
    ctx = ctx_of(request)
    principal = await current_principal(request)
    if principal is None:
        _csrf_refused(request, "/logout")
        return error_page(request, 403)
    form = await read_form(request)
    if form is None or not auth.csrf_matches(form.get(auth.CSRF_FIELD), principal.csrf_hash):
        _csrf_refused(request, "/logout")
        return error_page(request, 403)
    async with ctx.db().connection() as conn:
        await auth.sign_out(conn, principal, test_mode=ctx.settings.test_mode)
    request.scope.setdefault("state", {}).pop(ROTATED_COOKIE_STATE, None)
    logs.log_event(log, "sign_out", user_id=principal.user_id)
    response = see_other("/login")
    response.headers.append("set-cookie", auth.clear_session_cookie())
    return response


# --------------------------------------------------------------------------
# Pages (5.10.3)
# --------------------------------------------------------------------------
@router.get("/")
async def root(request: Request) -> Response:
    principal = await current_principal(request)
    if principal is None:
        return login_redirect(request)
    return see_other("/pending")


_PENDING_SQL = (
    "SELECT ap.run_id, ap.deadline, r.incident_id, host(r.srcip) AS srcip, r.agent_id,"
    " r.action->>'agent_name' AS agent_name, al.rule_id, al.rule_level, i.alert_count"
    " FROM reflex.approvals ap"
    " JOIN reflex.runs r ON r.id = ap.run_id"
    " JOIN reflex.incidents i ON i.id = r.incident_id"
    " JOIN reflex.alerts al ON al.id = r.trigger_alert_id"
    " WHERE ap.status = 'pending' AND ap.tenant_id = ANY(%s::uuid[])"
    " ORDER BY ap.deadline, ap.id LIMIT %s"
)


@router.get("/pending")
async def pending(request: Request) -> Response:
    principal = await current_principal(request)
    if principal is None:
        return login_redirect(request)
    if not principal.tenants:
        return error_page(request, 403)
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_PENDING_SQL, (sorted(principal.tenants), PENDING_ROWS_MAX))
            rows = await cur.fetchall()
    return render(request, "pending.html", principal=principal, rows=rows)


_INCIDENT_SQL = (
    "SELECT id, tenant_id, status, group_key_type, host(srcip) AS srcip, rule_agent_key,"
    " first_seen, last_seen, alert_count, max_level, rule_ids, agent_ids, closed_at,"
    " close_reason FROM reflex.incidents WHERE id = %s"
)
_ALERTS_SQL = (
    "SELECT id, received_at, rule_id, rule_level, rule_description, agent_id, agent_name,"
    " host(srcip) AS srcip, srcip_raw, srcip_invalid, raw, raw_purged_at"
    " FROM reflex.alerts WHERE incident_id = %s ORDER BY received_at DESC, id DESC LIMIT %s"
)
_INCIDENT_RUNS_SQL = (
    "SELECT r.id, r.tenant_id, r.state, r.state_reason, host(r.srcip) AS srcip, r.srcip_key,"
    " r.agent_id, r.action, r.trigger_alert_id, r.dispatched_at, r.block_expires_at,"
    " r.enrichment, r.created_at, r.action_digest, ap.id AS approval_id,"
    " ap.status AS approval_status, ap.deadline, ap.decided_at, ap.decided_channel,"
    " ap.decided_reason"
    " FROM reflex.runs r LEFT JOIN reflex.approvals ap ON ap.run_id = r.id"
    " WHERE r.incident_id = %s ORDER BY r.created_at, r.id"
)
_RUN_FACTS_SQL = (
    "SELECT {now} AS now,"
    " (SELECT min(received_at) FROM reflex.alerts"
    "   WHERE tenant_id = %(tenant)s AND srcip = %(srcip)s::inet) AS first_seen,"
    " (SELECT count(*) FROM reflex.alerts WHERE tenant_id = %(tenant)s"
    "   AND srcip = %(srcip)s::inet AND id <> %(trigger)s"
    "   AND received_at > {now} - make_interval(days => %(days)s)) AS history_alerts,"
    " (SELECT count(*) FROM reflex.runs WHERE tenant_id = %(tenant)s"
    "   AND srcip_key = %(srcip_key)s AND id <> %(run)s AND dispatched_at IS NOT NULL"
    "   AND created_at > {now} - make_interval(days => %(days)s)) AS prior_blocks,"
    " (SELECT count(*) FROM reflex.approvals WHERE tenant_id = %(tenant)s"
    "   AND status = 'pending' AND run_id <> %(run)s) AS other_pending"
)
_SKIPPED_SQL = (
    "SELECT seq, occurred_at, payload FROM reflex.ledger"
    " WHERE tenant_id = %s AND event_type = %s AND subject->>'incident_id' = %s"
    " ORDER BY seq DESC LIMIT %s"
)


def enrichment_line(enrichment: Any) -> str:
    """The 6.9 line, listing only the providers present, or ``Enrichment: none``."""
    parts: list[str] = []
    if isinstance(enrichment, dict):
        abuse = enrichment.get("abuseipdb")
        if isinstance(abuse, dict):
            parts.append(f"AbuseIPDB {abuse.get('score')}/100 ({abuse.get('reports')} reports)")
        grey = enrichment.get("greynoise")
        if isinstance(grey, dict):
            parts.append(f"GreyNoise {untrusted(grey.get('classification'), 40)},"
                         f" {untrusted(grey.get('name'), ENRICHMENT_NAME_LIMIT)}")
    return "Enrichment: " + ("; ".join(parts) if parts else "none")


def decision_outcome(run: dict[str, Any]) -> str:
    """The text shown instead of the forms once the approval is decided."""
    when = format_utc(run.get("decided_at"))
    channel = run.get("decided_channel") or ""
    reason = run.get("decided_reason")
    status_value = run.get("approval_status")
    if status_value == APPROVAL_APPROVED:
        return f"Approved at {when} ({channel})."
    if status_value == APPROVAL_DENIED:
        text = f"Denied at {when} ({channel})."
        return f"{text} Reason: {reason}." if reason else text
    if status_value == APPROVAL_EXPIRED:
        return "Expired: no action taken."
    return ""


def block_duration(action: dict[str, Any]) -> int:
    value = action.get("block_duration_s")
    return value if isinstance(value, int) else 0


def rollback_offered(run: dict[str, Any]) -> bool:
    """5.10.3: active, callback_timeout, failed with affected agents, or rollback_failed."""
    if run["state"] in ROLLBACK_STATES:
        return True
    return run["state"] == RUN_FAILED and bool(run.get("affected_agents"))


@router.get("/incidents/{incident_id}")
async def incident_page(request: Request, incident_id: str) -> Response:
    principal = await current_principal(request)
    if principal is None:
        return login_redirect(request)
    key = parse_uuid(incident_id)
    if key is None:
        return error_page(request, 404)
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_INCIDENT_SQL, (key,))
            incident = await cur.fetchone()
            if incident is None:
                return error_page(request, 404)
            tenant = str(incident["tenant_id"])
            if not principal.can_view(tenant):
                return error_page(request, 403)
            await cur.execute(_ALERTS_SQL, (key, ALERTS_PER_INCIDENT))
            alerts = await cur.fetchall()
            await cur.execute(_INCIDENT_RUNS_SQL, (key,))
            runs = await cur.fetchall()
            for run in runs:
                await cur.execute(_sql(_RUN_FACTS_SQL, request), {
                    "tenant": tenant, "srcip": run["srcip"], "srcip_key": run["srcip_key"],
                    "trigger": run["trigger_alert_id"], "run": run["id"],
                    "days": HISTORY_DAYS})
                facts = await cur.fetchone()
                assert facts is not None
                run["facts"] = facts
                first_seen = facts["first_seen"]
                age = None if first_seen is None else (facts["now"] - first_seen).total_seconds()
                run["first_seen_age"] = age
                run["single_recent"] = (age is not None and age < SINGLE_ALERT_WINDOW_S
                                        and incident["alert_count"] == 1)
                run["enrichment_line"] = enrichment_line(run["enrichment"])
                run["duration"] = block_duration(run["action"] or {})
                run["agent_name"] = (run["action"] or {}).get("agent_name", "")
                run["digest_hex"] = bytes(run["action_digest"]).hex()
                run["outcome"] = decision_outcome(run)
            await cur.execute(_SKIPPED_SQL, (tenant, EV_PROPOSAL_SKIPPED, key,
                                             SKIPPED_PER_INCIDENT))
            skipped = await cur.fetchall()
    for alert in alerts:
        alert["raw_text"] = None if alert["raw"] is None else _pretty(alert["raw"])
    return render(request, "incident.html", principal=principal, incident=incident,
                  alerts=alerts, runs=runs, skipped=skipped,
                  can_approve=principal.is_approver_of(tenant), pending=APPROVAL_PENDING,
                  not_approver_text=NOT_APPROVER_TEXT, allowlist_text=ALLOWLIST_PASSED_TEXT,
                  alert_text_limit=ALERT_TEXT_LIMIT, agent_name_limit=AGENT_NAME_LIMIT)


_RUN_SQL = (
    "SELECT r.id, r.tenant_id, r.incident_id, r.state, r.state_reason, host(r.srcip) AS srcip,"
    " r.agent_id, r.action, r.action_digest, r.dispatched_at, r.block_started_at,"
    " r.block_expires_at, r.affected_agents, r.failed_agents, r.rollback_cycle,"
    " r.rollback_attempts, r.rollback_next_attempt_at, r.created_at,"
    " ap.status AS approval_status, ap.deadline"
    " FROM reflex.runs r LEFT JOIN reflex.approvals ap ON ap.run_id = r.id WHERE r.id = %s"
)
_RUN_LEDGER_SQL = (
    "SELECT seq, occurred_at, event_type, actor_type, actor_id, payload FROM reflex.ledger"
    " WHERE subject->>'run_id' = %s ORDER BY seq"
)


def snapshot_fields(action: Any) -> list[tuple[str, str]]:
    """The action snapshot as ``(name, text)`` pairs; ``agent_name`` is untrusted text."""
    if not isinstance(action, dict):
        return []
    fields: list[tuple[str, str]] = []
    for name in sorted(action):
        value = action[name]
        if name == "agent_name":
            text = untrusted(value, AGENT_NAME_LIMIT)
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = str(value)
        fields.append((name, text))
    return fields


@router.get("/runs/{run_id}")
async def run_page(request: Request, run_id: str) -> Response:
    principal = await current_principal(request)
    if principal is None:
        return login_redirect(request)
    key = parse_uuid(run_id)
    if key is None:
        return error_page(request, 404)
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_RUN_SQL, (key,))
            run = await cur.fetchone()
            if run is None:
                return error_page(request, 404)
            tenant = str(run["tenant_id"])
            if not principal.can_view(tenant):
                return error_page(request, 403)
            await cur.execute(_RUN_LEDGER_SQL, (key,))
            history = await cur.fetchall()
    may_roll_back = rollback_offered(run) and (
        principal.is_approver_of(tenant) or principal.is_operator_of(tenant))
    return render(request, "run.html", principal=principal, run=run,
                  snapshot=snapshot_fields(run["action"]),
                  digest=bytes(run["action_digest"]).hex(), history=history,
                  may_roll_back=may_roll_back, pending=APPROVAL_PENDING)


# --------------------------------------------------------------------------
# Decision forms (5.10.4): approve and deny [REQ-APR-002..006, REQ-CISO-003, REQ-CISO-004]
# --------------------------------------------------------------------------
async def _signal_append_failure(request: Request, sqlstate: str | None, context: str) -> None:
    """``NOTIFY reflex_integrity`` so the worker runs the 12.5 steps (12.5.1 step 2)."""
    try:
        async with ctx_of(request).db().connection() as conn:
            await notify_append_failure_async(conn, sqlstate, context)
    except (psycopg.Error, OSError) as exc:
        logs.log_event(log, "integrity_signal_failed", logging.ERROR, error=type(exc).__name__)


async def _decision_form(request: Request, run_id: str, decision: str) -> Response:
    """One approve or deny form post: session, CSRF, then ``decisions.decide``."""
    route = f"/runs/{{id}}/{decision}"
    principal = await current_principal(request)
    if principal is None:
        _csrf_refused(request, route)
        return error_page(request, 403)
    form = await read_form(request)
    # A body that is not one well-formed form of at most 8 KiB carries no usable
    # CSRF token: 403 before any other effect (5.9.3), as for POST /logout.
    if form is None or not auth.csrf_matches(form.get(auth.CSRF_FIELD), principal.csrf_hash):
        _csrf_refused(request, route)
        return error_page(request, 403)
    key = parse_uuid(run_id)
    if key is None:
        return error_page(request, 404)
    ctx = ctx_of(request)
    context = "T2" if decision == DECISION_APPROVE else "T3"
    try:
        async with ctx.db().connection() as conn, conn.transaction():
            result = await decisions.decide(
                conn, key, decision, decisions.page_decider(principal.user_id), ctx.settings,
                test_mode=ctx.settings.test_mode,
                action_digest=form.get("action_digest") if decision == DECISION_APPROVE
                else None)
    except LedgerAppendError as exc:
        logs.log_event(log, "ledger_append_failed", logging.ERROR, sqlstate=exc.sqlstate or "",
                       context=context, run_id=key)
        await _signal_append_failure(request, exc.sqlstate, context)
        return error_page(request, 500)
    if result is None:
        return error_page(request, 404)
    logs.log_event(log, "decision", user_id=principal.user_id, run_id=key, decision=decision,
                   outcome=result.outcome, reason=result.reason or "")
    if result.accepted:
        return see_other(f"/runs/{key}")
    if result.reason == decisions.NOT_APPROVER:
        return error_page(request, 403)
    return error_page(request, 409, outcome=result.text)


@router.post("/runs/{run_id}/approve")
async def approve_form(request: Request, run_id: str) -> Response:
    return await _decision_form(request, run_id, DECISION_APPROVE)


@router.post("/runs/{run_id}/deny")
async def deny_form(request: Request, run_id: str) -> Response:
    return await _decision_form(request, run_id, DECISION_DENY)


@router.post("/runs/{run_id}/rollback")
async def rollback_form(request: Request, run_id: str) -> Response:
    """5.10.4 Roll back: session, CSRF, then ``rollback.request_rollback`` (T12 or T13)
    [REQ-RB-003]. Approver or operator of the run's tenant; otherwise 403 and
    ``decision_refused(not_approver, decision rollback)``; a state that cannot roll
    back is 409 ``invalid_state``."""
    route = "/runs/{id}/rollback"
    principal = await current_principal(request)
    if principal is None:
        _csrf_refused(request, route)
        return error_page(request, 403)
    form = await read_form(request)
    if form is None or not auth.csrf_matches(form.get(auth.CSRF_FIELD), principal.csrf_hash):
        _csrf_refused(request, route)
        return error_page(request, 403)
    key = parse_uuid(run_id)
    if key is None:
        return error_page(request, 404)
    ctx = ctx_of(request)
    try:
        async with ctx.db().connection() as conn, conn.transaction():
            result = await rollback.request_rollback(
                conn, key, decisions.page_decider(principal.user_id),
                test_mode=ctx.settings.test_mode)
    except LedgerAppendError as exc:
        logs.log_event(log, "ledger_append_failed", logging.ERROR, sqlstate=exc.sqlstate or "",
                       context="T12", run_id=key)
        await _signal_append_failure(request, exc.sqlstate, "T12")
        async with ctx.db().connection() as conn:  # 12.5.1 step 5: a read only
            expires = await rollback.block_expires_at(conn, key)
        return error_page(request, 503, outcome=rollback.not_recorded_text(expires))
    if result is None:
        return error_page(request, 404)
    logs.log_event(log, "decision", user_id=principal.user_id, run_id=key,
                   decision="rollback", outcome=result.outcome, reason=result.reason or "")
    if result.accepted:
        return see_other(f"/runs/{key}")
    if result.reason == decisions.NOT_APPROVER:
        return error_page(request, 403)
    return error_page(request, 409, outcome=rollback.outcome_text(result))


_LAST_VERIFY_SQL = (
    "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = 'last_verify'"
)
_HEAD_SQL = "SELECT seq FROM reflex.ledger_head"
_LEDGER_ROWS_SQL = (
    "SELECT seq, occurred_at, tenant_id, event_type, actor_type, actor_id, payload"
    " FROM reflex.ledger WHERE tenant_id = ANY(%s::uuid[]) ORDER BY seq DESC LIMIT %s"
)


@router.get("/ledger")
async def ledger_page(request: Request) -> Response:
    principal = await current_principal(request)
    if principal is None:
        return login_redirect(request)
    if not principal.is_operator:
        return error_page(request, 403)
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_LAST_VERIFY_SQL)
            found = await cur.fetchone()
            await cur.execute(_HEAD_SQL)
            head = await cur.fetchone()
            await cur.execute(_LEDGER_ROWS_SQL, (sorted(principal.tenants), LEDGER_PAGE_ROWS))
            rows = await cur.fetchall()
    last_verify = found["value"] if found is not None and isinstance(found["value"], dict) \
        else None
    return render(request, "ledger.html", principal=principal, last_verify=last_verify,
                  head_seq=head["seq"] if head is not None else 0, rows=rows,
                  hint=LEDGER_HINT)


# --------------------------------------------------------------------------
# Operator JSON API (5.8.1, 5.11)
# --------------------------------------------------------------------------
async def _api_principal(request: Request) -> auth.Principal | JSONResponse:
    principal = await current_principal(request)
    if principal is None:
        ctx_of(request).sampler.record_failure(request.url.path, "no_session", peer(request))
        return error_response(401, UNAUTHORIZED)
    if not principal.is_operator:
        return _forbidden_json()
    return principal


def _json(status_code: int, body: dict[str, Any],
          headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=body, headers=headers)


@router.get("/api/v1/status")
async def api_status(request: Request) -> JSONResponse:
    principal = await _api_principal(request)
    if isinstance(principal, JSONResponse):
        return principal
    ctx = ctx_of(request)
    body = await status.collect_async(ctx.db(), test_mode=ctx.settings.test_mode,
                                      stale_after_s=ctx.settings.intake_stale_after_s)
    return _json(200, body)


@router.get("/api/v1/ledger/verify")
async def api_verify_result(request: Request) -> JSONResponse:
    principal = await _api_principal(request)
    if isinstance(principal, JSONResponse):
        return principal
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        cur = await conn.execute(_LAST_VERIFY_SQL)
        found = await cur.fetchone()
    value = found[0] if found is not None and isinstance(found[0], dict) else {"ok": None}
    return _json(200, value)


_REQUEST_VERIFY_SQL = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, 'verify_requested_at', to_jsonb({now}), %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
    " WHERE (reflex.settings.value #>> '{{}}')::timestamptz"
    " <= {now} - make_interval(secs => %s) RETURNING id"
)
_RETRY_AFTER_SQL = (
    "SELECT greatest(1, ceil(extract(epoch FROM ((value #>> '{{}}')::timestamptz"
    " + make_interval(secs => %s) - {now}))))::int"
    " FROM reflex.settings WHERE tenant_id IS NULL AND key = 'verify_requested_at'"
)
VERIFY_CHANNEL: Final = "reflex_verify"


@router.post("/api/v1/ledger/verify")
async def api_verify_request(request: Request) -> JSONResponse:
    principal = await _api_principal(request)
    if isinstance(principal, JSONResponse):
        return principal
    if not auth.csrf_matches(request.headers.get(auth.CSRF_HEADER), principal.csrf_hash):
        _csrf_refused(request, "/api/v1/ledger/verify")
        return _forbidden_json()
    declared = content_length(request)
    if (declared is not None and declared > VERIFY_BODY_LIMIT) or \
            await read_body_capped(request, VERIFY_BODY_LIMIT) is None:
        return error_response(413, PAYLOAD_TOO_LARGE)
    async with ctx_of(request).db().connection() as conn, conn.transaction():
        cur = await conn.execute(_sql(_REQUEST_VERIFY_SQL, request),
                                 (f"operator:{principal.user_id}", VERIFY_INTERVAL_S))
        queued = await cur.fetchone()
        if queued is None:
            cur = await conn.execute(_sql(_RETRY_AFTER_SQL, request), (VERIFY_INTERVAL_S,))
            row = await cur.fetchone()
            retry = int(row[0]) if row is not None and row[0] is not None else VERIFY_INTERVAL_S
        else:
            await conn.execute(sql.SQL("NOTIFY {}").format(sql.Identifier(VERIFY_CHANNEL)))
    if queued is None:
        return _json(429, {"error": "rate_limited", "retry_after_s": retry},
                     headers={"Retry-After": str(retry)})
    logs.log_event(log, "verify_requested", user_id=principal.user_id)
    return _json(202, {"queued": True})
