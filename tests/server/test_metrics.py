"""GET /metrics: Prometheus 가 읽는 지표. 서버의 상태는 개요와 같은 값이고, 요청은 경로의 틀로만 센다."""
from __future__ import annotations

import re
import threading
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.metrics import FleetMetrics, RequestMetrics
from swinventory.server.observe import Served
from tests.server.access import bearer
from tests.server.conftest import T0, dpkg, make_snapshot

READ = bearer("rd")
NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
SAMPLE = re.compile(rf'({NAME})(?:\{{((?:[a-zA-Z_]\w*="(?:[^"\\\n]|\\["\\n])*",?)+)\}})? (-?\d+(?:\.\d+)?(?:e[+-]\d+)?|\+Inf|NaN)')


def scrape(client) -> dict[str, float]:
    answer = client.get("/metrics", headers=READ)
    assert answer.status_code == 200, answer.text
    assert answer.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8" and answer.headers["cache-control"] == "no-store"
    assert answer.text.endswith("\n")
    return parsed(answer.text)


def parsed(text: str) -> dict[str, float]:
    """규격대로 읽는다. 키는 이름{이름표} 그대로다."""
    found, described = {}, {}
    for line in text.splitlines():
        if line.startswith("# "):
            kind, name, said = line[2:].split(" ", 2)
            assert kind in ("HELP", "TYPE") and (name, kind) not in described and said, line
            described[name, kind] = said
            continue
        sample = SAMPLE.fullmatch(line)
        assert sample, line
        family = re.sub(r"_(bucket|sum|count)$", "", sample[1]) if (sample[1], "TYPE") not in described else sample[1]
        assert described[family, "TYPE"] in ("gauge", "counter", "histogram") and (family, "HELP") in described, line
        key = line.rsplit(" ", 1)[0]
        assert key not in found, f"겹치는 계열: {key}"
        found[key] = float(sample[3])
    return found


def client_of(repo, clock, key="k"):
    settings = ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("ad",))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": key * 40}), raise_server_exceptions=False)


@pytest.fixture
def client(repo, clock):
    return client_of(repo, clock)


def test_only_the_read_role_sees_the_metrics(client):
    assert [client.get("/metrics", headers=h).status_code for h in ({}, bearer("wrong"), bearer("ing"), READ, bearer("ad"))] == [401, 401, 403, 200, 200]


class _Job(Job):
    name, title = "prune", "정리"

    def __init__(self, state):
        self.state = state

    def run(self, progress):
        return JobResult(self.state)


def issue(client, host_id, hours):
    issued = client.post("/v1/tokens", headers=bearer("ad"), json={"name": "t", "role": "ingest", "host_id": host_id, "expires_hours": hours})
    assert issued.status_code == 201, issued.text


def test_fleet_values_are_those_of_the_overview(client, service, repo, clock):
    """수를 모두 다르게 만든다. 같은 수가 있으면 두 지표가 서로 바뀌어 나가도 모른다."""
    service.ingest(make_snapshot(host_id="gone", packages=[dpkg("bash", "1")]))
    for host_id in ("h1", "h2"):
        issue(client, host_id, 1)
    clock.advance(days=10)
    for host_id in ("h1", "h2", "h3"):
        issue(client, host_id, 24)
    issue(client_of(repo, clock, key="z"), "h1", None)
    for n in range(5):
        TestClient(client.app, client=(f"192.0.2.{n}", 1)).post("/v1/ingest", headers=bearer("no-such-token"), json={})
    now, waiting, failed, new = T0 + timedelta(days=10), {"reboot": True}, {"errors": {"software.dpkg": "읽지 못함"}}, {"kernel": "100.0"}
    for host_id, extra in (("h1", waiting | failed), ("h2", waiting | failed), ("h3", waiting), ("h4", new), ("h5", new), ("h6", new)):
        service.ingest(make_snapshot(host_id=host_id, at=now, packages=[dpkg("bash", "1")], **extra))
    client.put("/v1/settings/kernel-policy", headers=bearer("ad"), json={"rules": [{"os": "*", "min_kernel": "99.0"}]})
    repo.record_vulnerability_feed("nvd", "ok", "2026-11-14T00:00:00.000000Z", "2026-11-14T00:00:00.000000Z", "", "v", 1)
    repo.record_vulnerability_feed("osv", "failed", "2026-11-14T00:00:00.000000Z", None, "x", "", 0)
    JobRunner(repo, clock).run(_Job("ok"), "x")
    clock.advance(hours=1)
    JobRunner(repo, clock).run(_Job("failed"), "x")

    seen, overview = scrape(client), client.get("/v1/overview", headers=READ).json()
    for metric, key, count in (("hosts", "host_count", 7), ("hosts_stale", "stale_count", 1), ("hosts_failing", "error_count", 2),
                               ("hosts_reboot_required", "reboot_required_count", 3), ("hosts_noncompliant", "noncompliant_count", 4),
                               ("refused_agents", "refused_agent_count", 5)):
        assert seen[f"swinventory_{metric}"] == overview[key] == count, metric
    assert {state: seen[f"swinventory_tokens_{state}"] for state in overview["tokens"]} == overview["tokens"] == {"expiring": 3, "expired": 2, "key_changed": 1}
    assert seen['swinventory_feed_age_seconds{feed="nvd"}'] == 25 * 3600 == overview["feeds"][0]["age_seconds"]
    assert 'swinventory_feed_age_seconds{feed="osv"}' not in seen, "받은 적이 없으면 나이도 없다"
    assert (seen['swinventory_feed_problem{feed="nvd"}'], seen['swinventory_feed_problem{feed="osv"}']) == (0, 1)
    assert (seen['swinventory_job_problem{job="prune"}'], seen['swinventory_job_failures{job="prune"}']) == (1, 1)
    assert seen['swinventory_job_last_success_timestamp_seconds{job="prune"}'] == (T0 + timedelta(days=10)).timestamp()


COUNTS = {"hosts": "host_count", "hosts_stale": "stale_count", "hosts_failing": "error_count", "hosts_reboot_required": "reboot_required_count",
          "hosts_reboot_unknown": "reboot_unknown_count", "hosts_noncompliant": "noncompliant_count", "hosts_clock_skewed": "clock_skew_count",
          "hosts_identity_conflict": "identity_conflict_count", "refused_agents": "refused_agent_count"}


def test_every_count_goes_out_under_its_own_name(client, clock):
    overview = client.get("/v1/overview", headers=READ).json()
    assert set(COUNTS.values()) <= overview.keys()
    numbered = overview | {key: n for n, key in enumerate(COUNTS.values(), 1)}
    seen = parsed("\n".join(FleetMetrics(SimpleNamespace(build=lambda: numbered), clock).render()))
    assert {name: seen[f"swinventory_{name}"] for name in COUNTS} == {name: numbered[key] for name, key in COUNTS.items()}


def test_readers_that_arrive_together_share_one_count(client, clock):
    """서버가 많으면 세는 데 몇 초가 걸린다. 그동안 온 것마다 따로 세면 DB 연결과 스레드가 바닥난다."""
    overview, counting, go_on, counted = client.get("/v1/overview", headers=READ).json(), threading.Event(), threading.Event(), []

    def build():
        counted.append(True)
        counting.set()
        go_on.wait(10)
        return overview

    metrics, texts = FleetMetrics(SimpleNamespace(build=build), clock), []
    first, *others = [threading.Thread(target=lambda: texts.append("\n".join(metrics.render()))) for _ in range(4)]
    first.start()
    assert counting.wait(10)
    [reader.start() for reader in others]
    time.sleep(0.2)  # 기다리지 않는 코드라면 그 사이에 저마다 세기 시작한다
    go_on.set()
    [reader.join(10) for reader in (first, *others)]
    assert len(counted) == 1 and len(texts) == 4 and len(set(texts)) == 1


def requests_of(seen: dict[str, float]) -> dict[str, float]:
    return {key.removeprefix("swinventory_http_requests_total"): value for key, value in seen.items() if key.startswith("swinventory_http_requests_total")}


def test_requests_are_counted_by_route_template_even_if_refused_before_routing(client):
    for host_id in ("h1", "h2", "한글/x"):
        client.get(f"/v1/hosts/{host_id}", headers=READ)
    client.get("/v1/hosts?q=1", headers=READ)
    client.get("/v1/hosts")
    for body in ("{}", "x" * 10):
        client.post("/v1/ingest", headers=bearer("wrong"), content=body)
    client.put("/v1/hosts/h1/tags", headers=READ, json={})  # 역할이 모자라 본문을 읽은 뒤 거절한다
    client.put("/v1/hosts/h1/tags", json={})                # 토큰이 없어 라우트에 가기 전에 거절한다
    client.post("/mcp", json={})
    client.get("/")
    client.get("/style.css")
    client.get("/v1/no-such")
    client.request("PROPFIND", "/v1/hosts", headers=READ)
    seen = scrape(client)
    assert requests_of(seen) == {
        '{method="GET",route="/v1/hosts/{host_id}",status="404"}': 2,
        '{method="GET",route="/v1/hosts",status="200"}': 1, '{method="GET",route="/v1/hosts",status="401"}': 1,
        '{method="POST",route="/v1/ingest",status="401"}': 2,
        '{method="PUT",route="/v1/hosts/{host_id}/tags",status="403"}': 1, '{method="PUT",route="/v1/hosts/{host_id}/tags",status="401"}': 1,
        '{method="POST",route="/mcp",status="401"}': 1,
        '{method="GET",route="other",status="200"}': 2, '{method="GET",route="other",status="404"}': 2,
        '{method="other",route="other",status="405"}': 1,
    }
    spent = 'swinventory_http_request_duration_seconds_{}{{method="POST",route="/v1/ingest"}}'
    assert seen[spent.format("count")] == 2 and seen[spent.format("sum")] > 0


def test_strangers_cannot_add_series(client):
    scrape(client)
    before = len(scrape(client))
    for i in range(300):
        client.request(f"M{i}", f"/v1/x{i}", headers={"X": str(i)})
        client.get(f"/nothing/{i}")
        client.get(f"/v1/hosts/{i}")
    assert len(scrape(client)) - before <= 3 * (1 + 13), "method·route·status 하나마다 횟수 1개와 시간 13개"


def test_durations_are_cumulative_buckets():
    metrics = RequestMetrics()
    for seconds in (0.004, 0.01, 0.12, 0.3, 42.0):
        metrics.served(Served(method="GET", path="/v1/hosts/h1", route="/v1/hosts/{host_id}", status=200, seconds=seconds,
                              address="192.0.2.1", credentials=True, sender=None))
    seen = parsed("\n".join(metrics.render()))
    family, labels = "swinventory_http_request_duration_seconds", 'method="GET",route="/v1/hosts/{host_id}"'
    assert {key: value for key, value in seen.items() if key.startswith(family)} == {
        **{f'{family}_bucket{{{labels},le="{bound}"}}': count for bound, count in (
            ("0.01", 2), ("0.025", 2), ("0.05", 2), ("0.1", 2), ("0.25", 3), ("0.5", 4), ("1.0", 4), ("2.5", 4), ("5.0", 4), ("10.0", 4), ("+Inf", 5))},
        f"{family}_sum{{{labels}}}": 42.434, f"{family}_count{{{labels}}}": 5}


def test_frequent_scrapes_do_not_recount_the_fleet(client, service, repo, clock, monkeypatch):
    asked, original = [], repo.overview
    monkeypatch.setattr(repo, "overview", lambda *a, **k: asked.append(1) or original(*a, **k))
    assert scrape(client)["swinventory_hosts"] == 0
    service.ingest(make_snapshot(host_id="new"))
    clock.advance(seconds=29)
    assert scrape(client)["swinventory_hosts"] == 0 and len(asked) == 1
    clock.advance(seconds=1)
    assert scrape(client)["swinventory_hosts"] == 1 and len(asked) == 2
    clock.advance(hours=-5)
    scrape(client)
    assert len(asked) == 3, "시계를 되돌려도 옛 값에 머물지 않는다"


def test_failed_count_is_not_remembered(client, repo, monkeypatch):
    original = repo.overview
    monkeypatch.setattr(repo, "overview", lambda *a, **k: 1 / 0)
    assert client.get("/metrics", headers=READ).status_code == 500
    monkeypatch.setattr(repo, "overview", original)
    assert scrape(client)["swinventory_hosts"] == 0
