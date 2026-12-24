"""이력 API 의 기간·정렬·쪽과 전체 CSV 내보내기를 검증한다."""
import csv
import io
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.domain import ChangeEvent, EventType
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import T0, make_snapshot

RD = {"Authorization": "Bearer read-tok"}
ING = {"Authorization": "Bearer ing-tok"}


def test_event_pages_report_total_and_csv_exports_all_matching_rows(repo, clock):
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",)), clock=clock))
    snap = make_snapshot(host_id="events-1", hostname="events01")
    assert client.post("/v1/ingest", headers=ING, json=snap.to_dict()).status_code == 200
    occurred = normalize_ts(T0)
    repo.add_events("events-1", None, occurred, [
        ChangeEvent(EventType.PACKAGE_INSTALLED, "package", f"pkg-{number:04d}", None, "1.0")
        for number in range(1005)
    ])

    first = client.get("/v1/events", headers=RD, params={"page": 1, "page_size": 200})
    assert first.status_code == 200
    assert first.json()["total"] == 1005 and len(first.json()["items"]) == 200
    last = client.get("/v1/events", headers=RD, params={"page": 6, "page_size": 200})
    assert last.json()["total"] == 1005 and len(last.json()["items"]) == 5

    legacy = client.get("/v1/events", headers=RD, params={"limit": 1000})
    assert isinstance(legacy.json(), list) and len(legacy.json()) == 1000
    assert legacy.headers["X-Total-Count"] == "1005" and legacy.headers["X-Result-Truncated"] == "true"

    exported = client.get("/v1/events", headers=RD, params={"format": "csv", "limit": 10})
    rows = list(csv.reader(io.StringIO(exported.text)))
    assert exported.status_code == 200 and exported.headers["X-Total-Count"] == "1005"
    assert len(rows) == 1006  # header + 모든 이벤트


@pytest.fixture
def history(repo, clock):
    """세 서버의 이력 60건. 나중에 도착한 옛 이력이 섞여 있어 번호 순서와 시각 순서가 다르다."""
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",)), clock=clock))
    for name in ("web01", "api01", "db01"):
        assert client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id=f"id-{name}", hostname=name).to_dict()).status_code == 200
    kinds = (EventType.PACKAGE_INSTALLED, EventType.PACKAGE_REMOVED, EventType.PORT_OPENED)
    for number in range(60):
        at = normalize_ts(T0 + timedelta(hours=number * 37 % 20))
        event = ChangeEvent(kinds[number % 3], "package", f"pkg-{number * 7 % 10}", None, "1.0")
        repo.add_events(f"id-{('web01', 'api01', 'db01')[number * 11 % 3]}", None, at, [event])
    return client


def _get(client, **params):
    response = client.get("/v1/events", headers=RD, params=params)
    assert response.status_code == 200, response.text
    return response


def _pages(client, size=7, **params):
    """마지막 쪽까지 넘기며 모은 행."""
    rows, page = [], 1
    while True:
        found = _get(client, page=page, page_size=size, **params).json()
        rows += found["items"]
        if page * size >= found["total"]:
            assert len(rows) == found["total"]
            return rows
        page += 1


def _csv_ids(client, **params):
    return [int(row["id"]) for row in csv.DictReader(io.StringIO(_get(client, format="csv", **params).content.decode("utf-8-sig")))]


def test_history_is_newest_first_by_the_time_it_happened(history):
    rows = _pages(history)
    newest_first = sorted(rows, key=lambda row: (row["occurred_at"], row["id"]), reverse=True)
    assert rows == newest_first and [row["id"] for row in rows] != sorted((row["id"] for row in rows), reverse=True)
    assert _get(history, limit=5).json() == rows[:5]
    host = [row["id"] for row in rows if row["host_id"] == "id-web01"]
    assert [row["id"] for row in history.get("/v1/hosts/id-web01", headers=RD).json()["events"]] == host
    assert [row["id"] for row in history.get("/v1/overview", headers=RD).json()["recent_events"]] == [row["id"] for row in rows[:20]]


@pytest.mark.parametrize("sort", ["occurred_at", "hostname", "event_type", "subject_key"])
def test_sorting_covers_the_whole_history_not_one_page(history, sort):
    """같은 값끼리는 어느 방향이든 최근 것이 먼저다."""
    rows = sorted(_pages(history), key=lambda row: (row["occurred_at"], row["id"]), reverse=True)
    for direction in ("asc", "desc"):
        expected = [row["id"] for row in (sorted(rows, key=lambda row: row[sort], reverse=direction == "desc") if sort != "occurred_at"
                                          else rows[::1 if direction == "desc" else -1])]
        assert [row["id"] for row in _pages(history, sort=sort, direction=direction)] == expected
        assert _csv_ids(history, sort=sort, direction=direction) == expected
        assert [row["id"] for row in _get(history, sort=sort, direction=direction, limit=9).json()] == expected[:9]


def test_a_period_has_an_end_and_the_end_is_not_included(history):
    start, end = (normalize_ts(T0 + timedelta(hours=hours)) for hours in (5, 9))
    inside = [row for row in _pages(history) if start <= row["occurred_at"] < end]
    assert len(inside) == 12
    assert _pages(history, since=start, until=end) == inside and _csv_ids(history, since=start, until=end) == [row["id"] for row in inside]
    local = {"since": "2026-11-05T14:00:00+09:00", "until": "2026-11-05T18:00:00+09:00"}   # 화면은 보는 사람의 자정을 보낸다
    assert _pages(history, **local) == inside
    listed = _get(history, since=start, until=end, limit=3)
    assert (listed.headers["X-Total-Count"], listed.headers["X-Result-Truncated"]) == ("12", "true")
    only = {"host": "id-web01", "type": "package_removed"}
    assert _pages(history, since=start, until=end, **only) == [row for row in inside if (row["host_id"], row["event_type"]) == tuple(only.values())]
    assert _pages(history, since=end, until=start) == []


@pytest.mark.parametrize("wrong", [{"sort": "detail"}, {"sort": "id; drop table hosts"}, {"direction": "up"}])
def test_an_unknown_order_is_refused(history, wrong):
    assert history.get("/v1/events", headers=RD, params=wrong).status_code == 422
