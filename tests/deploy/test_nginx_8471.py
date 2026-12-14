"""deploy/wazuh-host/nginx/reflex-8471.conf: its shape, nginx -t, and its behaviour (WP-18).

[REQ-NET-001, REQ-CISO-016, REQ-SEC-002, REQ-SEC-009]

Runs the pinned nginx image (requirements/tools.txt "#image nginx") with the file
included inside an ``http`` block, as the Wazuh host's nginx includes ``conf.d`` (VERIFY
with ``nginx -T``, P-07.1). The behaviour checks run a stub upstream on
127.0.0.1:5678 in the nginx container's network and send raw requests to 8471:

* as shipped, the probe's source (127.0.0.1) is not the Reflex host: the two webhook paths get 403
  from the ``deny``, every other target 404, and nothing reaches the upstream;
* with the ``allow`` line pointed at the probe (a test copy only), the two exact
  paths reach n8n's fixed paths with Authorization kept and the forwarding headers
  removed, n8n's status codes pass through, and every other method, raw URI or
  oversized body is answered by nginx itself.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path

import deploy_support
import pytest
from deploy_support import ROOT, SUPPORT

pytestmark = [pytest.mark.wp18]

docker_required = deploy_support.docker_required
base_image = deploy_support.base_image

CONF = ROOT / "deploy" / "wazuh-host" / "nginx" / "reflex-8471.conf"
H2_MESH_IP = "100.64.0.10"
NGINX_TEST_CONF = """\
user nginx;
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 64; }
http {
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/reflex-8471.conf;
}
"""


def nginx_image() -> str:
    tools = (ROOT / "requirements" / "tools.txt").read_text(encoding="utf-8")
    m = re.search(r"^#image nginx \S+ (\S+@sha256:[0-9a-f]{64})$", tools, re.M)
    assert m, "requirements/tools.txt has no digest-pinned '#image nginx' line"
    return m.group(1)


def test_conf_allows_one_mesh_address_then_denies_all():
    text = CONF.read_text(encoding="utf-8")
    assert re.findall(r"^\s*allow (\S+);$", text, re.M) == [H2_MESH_IP]
    assert re.search(rf"^\s*allow {re.escape(H2_MESH_IP)};\n\s*deny all;$", text, re.M)
    assert "Replace 100.64.0.10 with the Reflex host's mesh IP" in text
    assert "listen 0.0.0.0:8471;" in text and "[::]:8471" not in text


def _conf_dir(tmp_path: Path, conf_text: str) -> Path:
    d = tmp_path / f"nginx-{uuid.uuid4().hex[:8]}"
    (d / "conf.d").mkdir(parents=True)
    (d / "conf.d" / "reflex-8471.conf").write_text(conf_text, encoding="utf-8")
    (d / "reflex-test.conf").write_text(NGINX_TEST_CONF, encoding="utf-8")
    return d


def _mounts(d: Path) -> list[str]:
    return ["-v", f"{d / 'conf.d'}:/etc/nginx/conf.d:ro",
            "-v", f"{d / 'reflex-test.conf'}:/etc/nginx/reflex-test.conf:ro"]


@pytest.fixture(scope="module")
def nginx(docker_required: None) -> str:
    ref = nginx_image()
    if subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode:
        subprocess.run(["docker", "pull", "--quiet", ref], check=True, capture_output=True,
                       timeout=600)
    return ref


def test_nginx_accepts_the_file_inside_an_http_block(nginx, tmp_path):
    d = _conf_dir(tmp_path, CONF.read_text(encoding="utf-8"))
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", *_mounts(d), "--entrypoint", "nginx",
         nginx, "-t", "-c", "/etc/nginx/reflex-test.conf"],
        capture_output=True, text=True, timeout=120, check=False)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "syntax is ok" in out and "test is successful" in out
    assert "[warn]" not in out and "[emerg]" not in out


def _probe(nginx: str, python: str, d: Path) -> tuple[dict, str]:
    name = f"reflex-nginx-8471-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "--network", "bridge", *_mounts(d),
         "--entrypoint", "nginx", nginx, "-c", "/etc/nginx/reflex-test.conf",
         "-g", "daemon off;"], check=True, capture_output=True, timeout=120)
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", "--network", f"container:{name}",
             "-v", f"{SUPPORT / 'nginx_8471_probe.py'}:/probe.py:ro", "--entrypoint", "python3",
             python, "-I", "/probe.py"], capture_output=True, text=True, timeout=180,
            check=False)
        assert proc.returncode == 0, proc.stderr
        log = subprocess.run(["docker", "exec", name, "cat",
                              "/var/log/nginx/reflex-8471.access.log"],
                             capture_output=True, text=True, timeout=30, check=True).stdout
        return json.loads(proc.stdout), log
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)


def _by(result, name):
    return [c for c in result["cases"] if c["name"] == name]


def test_a_source_other_than_h2_gets_403_or_404_and_never_reaches_n8n(nginx, base_image,
                                                                      tmp_path):
    result, log = _probe(nginx, base_image, _conf_dir(tmp_path, CONF.read_text("utf-8")))
    assert result["upstream"] == []
    for c in result["cases"]:
        exact = c["target"] in ("/webhook/reflex-p1-act", "/webhook/reflex-p1-rollback")
        expected = 403 if exact and c["method"] == "POST" else 404
        if c["name"] == "body-over-16k":
            expected = 413  # client_max_body_size is checked before the access phase
        assert c["status"] == expected, c
    assert "us=-" in log and not re.search(r"us=\d", log)


def test_h2_reaches_only_the_two_fixed_paths_with_forwarding_headers_removed(
        nginx, base_image, tmp_path):
    text = CONF.read_text(encoding="utf-8")
    assert text.count(f"allow {H2_MESH_IP};") == 1
    result, log = _probe(nginx, base_image,
                         _conf_dir(tmp_path, text.replace(f"allow {H2_MESH_IP};",
                                                          "allow 127.0.0.1;")))
    statuses = {c["name"]: c for c in result["cases"]}
    assert statuses["act"]["status"] == 200 and statuses["act"]["upstream_hits"] == 1
    assert statuses["rollback"]["status"] == 200
    assert statuses["upstream-409"]["status"] == 409  # proxy_intercept_errors stays off
    assert statuses["upstream-503"]["status"] == 503
    for c in _by(result, "method") + _by(result, "path"):
        assert (c["status"], c["upstream_hits"]) == (404, 0), c
    assert statuses["body-16k"]["status"] == 200
    assert (statuses["body-over-16k"]["status"], statuses["body-over-16k"]["upstream_hits"]) \
        == (413, 0)

    seen = result["upstream"]
    assert {u["target"] for u in seen} == {"/webhook/reflex-p1-act",
                                           "/webhook/reflex-p1-rollback"}
    assert all(u["method"] == "POST" for u in seen)
    for u in seen:
        h = u["headers"]
        assert h["host"] == "127.0.0.1:5678"
        for gone in ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
                     "forwarded"):
            assert gone not in h, (gone, u)
    spoofed = [u for u in seen if "authorization" in u["headers"]]
    assert len(spoofed) == 2
    assert all(u["headers"]["authorization"] == "Bearer probe.header.value" for u in spoofed)

    assert "probe.header.value" not in log  # Authorization is never logged
    assert re.search(r'"POST /webhook/reflex-p1-act" 200 \d+ \S+ us=200', log)
    assert re.search(r'"POST /webhook/reflex-p1-act" 409 \d+ \S+ us=409', log)
    assert re.search(r'"GET /webhook/reflex-p1-act" 404 \d+ \S+ us=-', log)
