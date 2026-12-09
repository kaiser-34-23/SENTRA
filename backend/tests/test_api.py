"""SENTRA backend API integration tests."""
import os
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
import requests

BASE_URL = os.environ.get("REACT_APP_BACKEND_URL", "http://127.0.0.1:8001").rstrip("/")
API = f"{BASE_URL}/api"


@pytest.fixture(scope="module")
def s():
    return requests.Session()


# Environments
def test_environments_list(s):
    r = s.get(f"{API}/environments", timeout=15)
    assert r.status_code == 200
    envs = r.json()
    ids = {e["id"] for e in envs}
    assert ids == {"acme-retail", "fincorp-bank", "healthops"}
    for e in envs:
        assert e.get("synthetic") is True
        assert "finding_count" in e
        assert "findings" not in e
        assert "assets" in e


# Scan errors
def test_scan_unauthorized(s):
    r = s.post(f"{API}/scans", json={"environment_id": "acme-retail", "authorized": False}, timeout=15)
    assert r.status_code == 400


def test_scan_unknown_env(s):
    r = s.post(f"{API}/scans", json={"environment_id": "does-not-exist", "authorized": True}, timeout=15)
    assert r.status_code == 404


def test_bad_results_404(s):
    r = s.get(f"{API}/scans/nonexistent-id/results", timeout=15)
    assert r.status_code == 404


# SSE + results per env
def _run_scan(s, env_id):
    r = s.post(f"{API}/scans", json={"environment_id": env_id, "authorized": True}, timeout=15)
    assert r.status_code == 200
    scan_id = r.json()["scan_id"]
    events, elapsed = _read_scan_stream(s, scan_id)
    return scan_id, events, elapsed


def _read_scan_stream(s, scan_id):
    events = []
    t0 = time.time()
    with s.get(f"{API}/scans/{scan_id}/stream", stream=True, timeout=30) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        for line in resp.iter_lines(decode_unicode=True):
            if line and line.startswith("data: "):
                events.append(json.loads(line[6:]))
                if events[-1].get("type") == "complete":
                    break
    elapsed = time.time() - t0
    return events, elapsed


@pytest.fixture
def live_endpoint():
    paths = []

    class Endpoint(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            if self.path == "/start/":
                self.send_response(302)
                self.send_header("Location", "/app/?next=/")
                # A scanner reading the body would fail on this truncated response.
                self.send_header("Content-Length", "1000000")
            elif self.path == "/app/?next=/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Set-Cookie", "session=contains-secure-httponly-samesite")
                self.send_header("Set-Cookie", "prefs=1; Secure; HttpOnly; SameSite=Lax")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
            elif self.path == "/offsite/":
                self.send_response(302)
                self.send_header("Location", "https://example.invalid/elsewhere")
            else:
                self.send_response(403)
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Endpoint) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", paths
        finally:
            server.shutdown()
            thread.join()


def test_live_read_only_scan(s, live_endpoint):
    origin, paths = live_endpoint
    start = s.post(f"{API}/scans", json={"target": f"{origin}/start/", "authorized": True}, timeout=15)
    start.raise_for_status()
    scan_id = start.json()["scan_id"]
    events, _ = _read_scan_stream(s, scan_id)
    result = s.get(f"{API}/scans/{scan_id}/results", timeout=15).json()
    assert events[-1]["type"] == "complete"
    assert paths == ["/start/", "/app/?next=/"]
    assert result["synthetic"] is False
    assert result["environment"]["observed"]["status_code"] == 200
    assert result["environment"]["observed"]["final_url"] == f"{origin}/app/?next=/"
    assert result["score"]["overall"] == events[-1]["score"]
    findings = {finding["id"]: finding for finding in result["findings"]}
    assert "LIVE-CSP" in findings
    for flag in ["SECURE", "HTTPONLY", "SAMESITE"]:
        evidence = findings[f"LIVE-COOKIE-{flag}"]["evidence"]
        assert evidence.endswith(": session")
    assert findings["LIVE-CORS"]["severity"] == "info"


@pytest.mark.parametrize(("path", "status", "diagnostic"), [
    ("/offsite/", 302, "redirects outside the allowed origin"),
    ("/forbidden/", 403, "HTTP 403"),
])
def test_live_incomplete_assessment(s, live_endpoint, path, status, diagnostic):
    origin, paths = live_endpoint
    start = s.post(f"{API}/scans", json={"target": f"{origin}{path}", "authorized": True}, timeout=15)
    start.raise_for_status()
    scan_id = start.json()["scan_id"]
    completed = s.post(f"{API}/scans/{scan_id}/complete", timeout=15)
    completed.raise_for_status()
    result = s.get(f"{API}/scans/{scan_id}/results", timeout=15).json()
    assert paths == [path]
    assert result["status"] == "complete"
    assert result["score"] is None
    assert result["environment"]["observed"]["status_code"] == status
    assert diagnostic in result["environment"]["observed"]["error"]
    assert s.post(f"{API}/scans/{scan_id}/ai-analysis", timeout=15).status_code == 409


@pytest.fixture(scope="module")
def acme_scan(s):
    return _run_scan(s, "acme-retail")


def test_sse_stream_acme(acme_scan):
    scan_id, events, elapsed = acme_scan
    logs = [e for e in events if e.get("type") == "log"]
    completes = [e for e in events if e.get("type") == "complete"]
    assert len(logs) >= 15, f"expected ~17 log events, got {len(logs)}"
    assert len(completes) == 1
    assert 5 <= elapsed <= 15, f"scan took {elapsed}s, expected ~7s"


def test_results_acme(s, acme_scan):
    scan_id, _, _ = acme_scan
    r = s.get(f"{API}/scans/{scan_id}/results", timeout=15)
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "complete"
    assert len(data["findings"]) == 11
    assert len(data["attack_paths"]) >= 4
    score = data["score"]
    assert 0 <= score["overall"] <= 100
    assert "grade" in score
    assert len(score["categories"]) == 5
    assert set(score["severity_counts"].keys()) >= {"critical", "high", "medium", "low", "info"}
    graph = data["graph"]
    node_ids = {n["id"] for n in graph["nodes"]}
    assert "attacker" in node_ids
    assert any(nid.startswith("asset:") for nid in node_ids)
    # remediation P0 first
    prios = [r_["priority"] for r_ in data["remediation"]]
    assert prios == sorted(prios)
    # attack path fields
    for p in data["attack_paths"]:
        assert "node_ids" in p and "edge_ids" in p and "steps" in p
        assert 0 < p["likelihood"] <= 1
        assert "rank" in p


def test_remediation_simulation_is_recalculated_and_non_persistent(s, acme_scan):
    scan_id, _, _ = acme_scan
    baseline = s.get(f"{API}/scans/{scan_id}/results", timeout=15).json()
    fixed_id = baseline["attack_paths"][0]["node_ids"][0]

    r = s.post(
        f"{API}/scans/{scan_id}/simulate-remediation",
        json={"finding_ids": [fixed_id]},
        timeout=15,
    )
    assert r.status_code == 200, r.text
    simulated = r.json()
    assert simulated["status"] == "simulated"
    assert simulated["fixed_finding_ids"] == [fixed_id]
    assert fixed_id not in {finding["id"] for finding in simulated["findings"]}
    assert simulated["score"]["overall"] > baseline["score"]["overall"]
    assert simulated["comparison"]["risk_after"] < simulated["comparison"]["risk_before"]
    assert simulated["comparison"]["broken_path_count"] >= 1
    assert simulated["comparison"]["removed_edge_ids"]

    original = s.get(f"{API}/scans/{scan_id}/results", timeout=15).json()
    assert original["score"] == baseline["score"]
    assert fixed_id in {finding["id"] for finding in original["findings"]}


def test_results_fincorp(s):
    scan_id, _, _ = _run_scan(s, "fincorp-bank")
    r = s.get(f"{API}/scans/{scan_id}/results", timeout=15)
    data = r.json()
    assert len(data["findings"]) == 10
    assert len(data["attack_paths"]) >= 4


def test_results_healthops(s):
    scan_id, _, _ = _run_scan(s, "healthops")
    r = s.get(f"{API}/scans/{scan_id}/results", timeout=15)
    data = r.json()
    assert len(data["findings"]) == 10
    assert len(data["attack_paths"]) >= 4


# Determinism
def test_determinism_acme(s, acme_scan):
    scan_id1, _, _ = acme_scan
    r1 = s.get(f"{API}/scans/{scan_id1}/results", timeout=15).json()
    scan_id2, _, _ = _run_scan(s, "acme-retail")
    r2 = s.get(f"{API}/scans/{scan_id2}/results", timeout=15).json()
    assert r1["score"]["overall"] == r2["score"]["overall"]
    p1 = [p["node_ids"] for p in r1["attack_paths"]]
    p2 = [p["node_ids"] for p in r2["attack_paths"]]
    assert p1 == p2
    assert len(r1["graph"]["edges"]) == len(r2["graph"]["edges"])


# AI analysis
def test_ai_analysis(s, acme_scan):
    scan_id, _, _ = acme_scan
    r = s.post(f"{API}/scans/{scan_id}/ai-analysis", timeout=90)
    assert r.status_code == 200, r.text
    data = r.json()
    assert "analysis" in data
    a = data["analysis"]
    for k in ["summary", "business_impact", "attacker_objective", "priority", "path_narratives", "remediation", "evidence_cited", "confidence"]:
        assert k in a, f"missing key: {k}"
    assert 0 <= a["confidence"] <= 1
    # Validate path/finding id references
    results = s.get(f"{API}/scans/{scan_id}/results", timeout=15).json()
    path_ids = {p["id"] for p in results["attack_paths"]}
    finding_ids = {f["id"] for f in results["findings"]}
    for pn in a["path_narratives"]:
        assert pn.get("path_id") in path_ids
    for rm in a["remediation"]:
        assert rm.get("finding_id") in finding_ids
    # ai_analysis now non-null
    assert results["ai_analysis"] is not None


# Incident demo
def test_incident_demo(s):
    r = s.get(f"{API}/incident/demo", timeout=15)
    assert r.status_code == 200
    data = r.json()
    step_keys = [s["key"] for s in data["steps"]]
    assert step_keys == ["detect", "investigate", "correlate", "explain", "recommend"]
    assert "findings" in data and isinstance(data["findings"], dict)
    assert "environment" in data
    assert "attack_paths" in data
