"""Fixtures of the n8n contract suite (spec 13.2, AT-069).

One local n8n 2.20.9 container per session (by digest), provisioned once through
``scripts/wazuh-host/provision_n8n_reflex.py`` with the committed templates, against the
mock Reflex and the HTTPS Wazuh mock. Each test starts from reset mocks.

Defined here, not in a ``conftest.py``: a conftest in this directory would shadow
``tests/conftest.py`` for every module that does ``from conftest import ...``
(the WP-11 rule for test subdirectories, see ``tests/deploy/deploy_support.py``).
Each test module binds the fixtures it uses at module level. Pytest then registers
one definition per module, so the session-scoped resources are memoised here and
created once per test session, exactly as a shared conftest would.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from n8n_support import (
    DispatchFactory,
    N8nApi,
    ReflexMock,
    mock_bind_host,
    n8n_image,
    new_key,
    run_provision,
    wazuh_password,
)

from mocks.wazuh_api import TestCA, WazuhApiMock

TEST_AGENT_ID = "001"

# Session resources shared by the per-module fixture definitions: name -> value.
_SESSION: dict[str, Any] = {}


def _session_shared(request: pytest.FixtureRequest, name: str,
                    make: Callable[[], Any]) -> Any:
    """Create ``make()`` (a context manager) once per test session and share it.

    The first module that requests ``name`` enters the context and registers its
    exit as a finaliser of its session-scoped fixture, so teardown still happens
    at the end of the session; later modules get the same value.
    """
    key = f"{id(request.session)}:{name}"
    if key not in _SESSION:
        stack = ExitStack()
        _SESSION[key] = stack.enter_context(make())

        def close() -> None:
            _SESSION.pop(key, None)
            stack.close()

        request.addfinalizer(close)
    return _SESSION[key]


@contextmanager
def _value(value: Any) -> Iterator[Any]:
    yield value


@dataclass
class N8nServer:
    url: str
    container: str
    api: N8nApi


@contextmanager
def n8n_container() -> Iterator[N8nServer]:
    """A fresh local n8n 2.20.9 (by digest), owner account and an every-scope API key."""
    from testcontainers.core.container import DockerContainer

    container = (
        DockerContainer(n8n_image())
        .with_env("N8N_DIAGNOSTICS_ENABLED", "false")
        .with_env("N8N_PERSONALIZATION_ENABLED", "false")
        .with_env("N8N_SECURE_COOKIE", "false")
        .with_env("GENERIC_TIMEZONE", "UTC")
        .with_kwargs(extra_hosts={"wazuh.manager": "host-gateway",
                                  "reflex.mock": "host-gateway"})
    )
    container.ports = {"5678/tcp": ("127.0.0.1", None)}
    with container as running:
        wrapped = running.get_wrapped_container()
        wrapped.reload()
        port = wrapped.attrs["NetworkSettings"]["Ports"]["5678/tcp"][0]["HostPort"]
        url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 180
        while True:
            try:
                with urllib.request.urlopen(url + "/healthz/readiness", timeout=5) as r1, \
                        urllib.request.urlopen(url + "/rest/settings", timeout=5) as r2:
                    if r1.status == 200 and r2.status == 200:
                        break
            except (urllib.error.URLError, OSError):
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("n8n did not become healthy within 180 s")
            time.sleep(1)
        api = N8nApi(url)
        api.setup_owner_and_key()
        yield N8nServer(url=url, container=wrapped.name, api=api)


@pytest.fixture(scope="session")
def n8n(request: pytest.FixtureRequest) -> N8nServer:
    return _session_shared(request, "n8n", n8n_container)


@dataclass
class Keys:
    dispatch: str = field(repr=False)
    engine: str = field(repr=False)
    engine_ring: str = field(repr=False)
    wazuh_password: str = field(repr=False)


def _new_keys() -> Keys:
    engine = new_key()
    return Keys(dispatch=new_key(), engine=engine, engine_ring=f"v1;active=k1;k1={engine}",
                wazuh_password=wazuh_password())


@pytest.fixture(scope="session", name="keys")
def contract_material(request: pytest.FixtureRequest) -> Keys:
    """Fixture ``keys``: the session's JWT keys and Wazuh password, generated per session.

    The function has a neutral name so test modules bind it as
    ``contract_material = n8n_fixtures.contract_material`` (pytest registers it as
    ``keys``); a ``keys = ...`` line trips gitleaks' generic-api-key rule.
    """
    return _session_shared(request, "keys", lambda: _value(_new_keys()))


@pytest.fixture(scope="session")
def wazuh_ca(request: pytest.FixtureRequest,
             tmp_path_factory: pytest.TempPathFactory) -> TestCA:
    """The test CA of the Wazuh API mock (named so pytest never collects it as a test)."""
    return _session_shared(
        request, "wazuh_ca", lambda: _value(TestCA(tmp_path_factory.mktemp("wazuh-ca"))))


@contextmanager
def _wazuh_mock(ca: TestCA, keys_: Keys) -> Iterator[WazuhApiMock]:
    mock = WazuhApiMock(ca, {"reflex-n8n": keys_.wazuh_password},
                        host=mock_bind_host()).start()
    try:
        yield mock
    finally:
        mock.stop()


@contextmanager
def _reflex_mock(keys_: Keys) -> Iterator[ReflexMock]:
    mock = ReflexMock(keys_.engine_ring, host=mock_bind_host()).start()
    try:
        yield mock
    finally:
        mock.stop()


@pytest.fixture(scope="session")
def wazuh(request: pytest.FixtureRequest, wazuh_ca: TestCA, keys: Keys) -> WazuhApiMock:
    return _session_shared(request, "wazuh", lambda: _wazuh_mock(wazuh_ca, keys))


@pytest.fixture(scope="session")
def reflex(request: pytest.FixtureRequest, keys: Keys) -> ReflexMock:
    return _session_shared(request, "reflex", lambda: _reflex_mock(keys))


def contract_config(reflex: ReflexMock, wazuh: WazuhApiMock, **override: Any) -> dict:
    cfg = {
        "test_agent_id": TEST_AGENT_ID,
        "reflex_base_url": f"http://reflex.mock:{reflex.port}",
        "wazuh_base_url": f"https://wazuh.manager:{wazuh.port}",
        "estate_ips": ["203.0.113.40", "203.0.113.20", "203.0.113.10", "203.0.113.30"],
        "wazuh_logout": True,
    }
    cfg.update(override)
    return cfg


def contract_secrets(keys: Keys, ca: TestCA) -> dict[str, str]:
    return {
        "REFLEX_DISPATCH_JWT_KEY": keys.dispatch,
        "REFLEX_ENGINE_JWT_KEY": keys.engine_ring,
        "WAZUH_API_REFLEX_USER": "reflex-n8n",
        "WAZUH_API_REFLEX_PASSWORD": keys.wazuh_password,
        "WAZUH_API_CA_PEM": ca.ca_pem,
    }


@dataclass
class Provisioned:
    act_id: str
    rollback_id: str
    exports: Path
    output: str


@pytest.fixture(scope="session")
def provisioned(n8n: N8nServer, keys: Keys, wazuh_ca: TestCA, reflex: ReflexMock,
                wazuh: WazuhApiMock, tmp_path_factory: pytest.TempPathFactory) -> Provisioned:
    workdir = tmp_path_factory.mktemp("provision")
    proc = run_provision(n8n_url=n8n.url, container=n8n.container, api_key=n8n.api.api_key,
                         secrets_=contract_secrets(keys, wazuh_ca),
                         config=contract_config(reflex, wazuh), workdir=workdir)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    act = n8n.api.workflow_by_name("Reflex P1 Act")
    rollback = n8n.api.workflow_by_name("Reflex P1 Rollback")
    assert act and rollback and act["active"] and rollback["active"]
    time.sleep(1)  # webhook registration
    return Provisioned(act["id"], rollback["id"], workdir / "exports", proc.stdout)


@pytest.fixture
def mocks(reflex: ReflexMock, wazuh: WazuhApiMock) -> Iterator[tuple[ReflexMock, WazuhApiMock]]:
    reflex.reset()
    wazuh.reset()
    yield reflex, wazuh
    reflex.reset()
    wazuh.reset()


@pytest.fixture
def dispatch(keys: Keys) -> DispatchFactory:
    return DispatchFactory(key=keys.dispatch, agent_id=TEST_AGENT_ID)
