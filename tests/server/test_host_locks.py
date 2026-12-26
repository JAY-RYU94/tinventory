"""같은 서버를 동시에 고치는 요청: 서로 기다리다 교착에 빠지거나 상대의 변경을 놓치지 않는다."""
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from functools import partial
from threading import Event

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.db_errors import translate
from swinventory.server.repo.errors import DeadlockError, RepositoryBusyError
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import TEST_DB_URL, dpkg, make_snapshot

postgres_only = pytest.mark.skipif(not (TEST_DB_URL or "").startswith("postgresql"), reason="SQLite 는 쓰기 트랜잭션이 하나뿐이라 겹치지 않는다")
ADMIN, INGEST = bearer(STATIC["admin"]), bearer(STATIC["ingest"])
DESK, NOTES = dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "1.0")


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()})
    client = TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}))
    assert ingest(client, clock, DESK, NOTES) == 200
    return client


@pytest.fixture
def approver(client):
    """업무용 앱을 승인할 수 있는 관리자."""
    user = create_user(client, "approver", "admin")
    headers = session(client, "approver")
    for package in (DESK, NOTES):
        ok(client.put("/v1/software-products/classification", headers=headers, json={
            "source": "dpkg", "name": package.name, "arch": package.arch, "category": "business_app", "product_name": package.name,
            "publisher": "Example", "evidence": "제품과 사용 범위를 확인했습니다."}))
    return {"id": user["id"], "headers": headers}


@pytest.fixture
def requester(client, approver):
    """h1 을 맡은 요청자."""
    user = create_user(client, "requester", "request")
    assert give(client, approver, user) == 200
    return {"id": user["id"], "headers": session(client, "requester")}


def ok(response):
    assert response.status_code < 300, response.text
    return response.json()


def ingest(client, clock, *packages):
    clock.advance(hours=1)
    return client.post("/v1/ingest", headers=INGEST, json=make_snapshot(at=clock(), packages=packages).to_dict()).status_code


def delete_host(client, host_id="h1", **asked):
    return client.delete(f"/v1/hosts/{host_id}", headers=ADMIN, params=asked).status_code


def save_tags(client, **tags):
    return client.put("/v1/hosts/h1/tags", headers=ADMIN, json=tags).status_code


def give(client, approver, user, *host_ids):
    return client.put(f"/v1/software-request-scopes/{user['id']}", headers=approver["headers"], json={"host_ids": host_ids or ["h1"]}).status_code


PURPOSE = "고객 문서 작성과 내부 업무에 사용합니다."


def version_key(package):
    return {key: getattr(package, key) for key in ("source", "name", "arch", "version")}


def request_use(client, requester):
    return client.post("/v1/software-request-batches", headers=requester["headers"], json={
        "host_id": "h1", "purpose": PURPOSE, "items": [version_key(NOTES), version_key(DESK)]})


def request_one(client, requester):
    return client.post("/v1/software-requests", headers=requester["headers"], json={**version_key(DESK), "host_ids": ["h1"], "purpose": PURPOSE})


def only(submitted):
    return submitted["requests"][0]


def requests(client, approver):
    return ok(client.get("/v1/software-requests", headers=approver["headers"]))["items"]


def act(client, approver, batch, action, **values):
    return client.post(f"/v1/software-request-batches/{batch['id']}/actions", headers=approver["headers"], json={
        "action": action, "items": [{"request_id": item["id"], "expected_revision": item["revision"]} for item in batch["items"]], **values})


def act_one(client, approver, item, action, **values):
    return client.post(f"/v1/software-requests/{item['id']}/actions", headers=approver["headers"], json={
        "action": action, "expected_revision": item["revision"], **values})


def in_review(submit, decide, submitted=lambda response: response):
    """검토 중인 신청을 만들고, 그것을 승인하는 함수를 돌려준다."""
    def prepare(client, clock, approver, requester):
        due_at, approval_until = (normalize_ts(clock() + timedelta(days=days)) for days in (7, 30))
        request = ok(decide(client, approver, submitted(ok(submit(client, requester))), "assign", assignee_id=approver["id"], due_at=due_at))
        return lambda: decide(client, approver, request, "approve", reason="업무에 필요한 것을 확인했습니다.", approval_until=approval_until).status_code
    return prepare


batch_in_review, request_in_review = in_review(request_use, act), in_review(request_one, act_one, only)


def someone_waits_for(repo, pid):
    with repo._engine.connect() as c:
        return c.scalar(text("SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))"), {"pid": pid}) > 0


def overlap(repo, first, second, *, hold_before):
    """first 를 hold_before 로 시작하는 SQL 바로 앞에서 멈추고 second 를 시작한다. second 가 first 를 기다리거나 끝나면 first 를 이어 간다.

    둘 다 DB 오류 없이 끝나야 한다. 다시 시도해서 성공한 것이면 차례를 기다린 것이 아니다."""
    reached, resume, holder, errors = Event(), Event(), [], []
    on_postgres = repo._engine.dialect.name == "postgresql"

    def pause(conn, _cursor, statement, *_):
        if not reached.is_set() and statement.startswith(hold_before):
            holder.append(conn.connection.dbapi_connection.info.backend_pid if on_postgres else time.monotonic())
            reached.set()
            resume.wait(20)

    def waiting():
        if not on_postgres:  # 기다리는지 물어볼 방법이 없다
            return time.monotonic() > holder[0] + 0.5
        return someone_waits_for(repo, holder[0])

    def failed(context):
        errors.append(str(context.original_exception))

    event.listen(repo._engine, "before_cursor_execute", pause)
    event.listen(repo._engine, "handle_error", failed)
    try:
        with ThreadPoolExecutor(2) as pool:
            one = pool.submit(first)
            assert reached.wait(20), one.result(1)
            two = pool.submit(second)
            deadline = time.monotonic() + 20
            while not (two.done() or waiting()) and time.monotonic() < deadline:
                time.sleep(0.01)
            resume.set()
            results = one.result(30), two.result(30)
        assert not errors
        return results
    finally:
        event.remove(repo._engine, "before_cursor_execute", pause)
        event.remove(repo._engine, "handle_error", failed)


# --- 겹친 요청 ---

@postgres_only
def test_hosts_are_locked_in_the_same_order_by_everyone(repo, client, clock):
    """가장 앞선 것을 기다리는 동안 다른 것을 쥐고 있으면, 그것을 먼저 쥔 요청과 서로를 기다릴 수 있다."""
    service = IngestService(repo, clock)
    for n in (5, 3, 0, 4, 2):  # 표에 든 순서는 h1 부터다
        service.ingest(make_snapshot(host_id=f"h{n}", at=clock()))
    requests = create_engine(repo._engine.url)  # 서로 다른 요청이 쥔 연결을 한 자리에서 다룬다
    with requests.connect() as holder, requests.connect() as waiter, ThreadPoolExecutor(1) as pool:
        repo._lock_hosts(holder, ["h0"])
        waiting = pool.submit(repo._lock_hosts, waiter, [f"h{n}" for n in (3, 1, 5, 0, 2, 4)])
        deadline = time.monotonic() + 20
        while not someone_waits_for(repo, holder.connection.dbapi_connection.info.backend_pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        with requests.connect() as other:
            free = set(other.scalars(text("SELECT host_id FROM hosts FOR UPDATE SKIP LOCKED")))
        holder.rollback()
        assert waiting.result(20) == {"h0", *free} and free == {"h1", "h2", "h3", "h4", "h5"}
    requests.dispose()


@postgres_only
@pytest.mark.parametrize("hold_before", ["INSERT INTO snapshots", "DELETE FROM installed_packages"])
def test_a_host_deleted_while_it_reports(repo, client, clock, hold_before):
    assert overlap(repo, lambda: ingest(client, clock, dpkg("CorpDesk", "2.0")), lambda: delete_host(client), hold_before=hold_before) == (200, 200)
    assert repo.get_host("h1") is None


@postgres_only
def test_a_report_that_waited_for_the_deletion_starts_over(repo, client, clock):
    assert overlap(repo, lambda: delete_host(client), lambda: ingest(client, clock, DESK),
                   hold_before="DELETE FROM installed_packages") == (200, 200)
    assert repo.host_detail("h1")["host"]["first_seen"] == normalize_ts(clock()) and repo.list_events() == []


@postgres_only
def test_an_approval_sees_what_the_overlapping_report_changed(repo, client, clock, approver, requester):
    approve = batch_in_review(client, clock, approver, requester)
    described = replace(NOTES, source_name="corp-notes")
    assert overlap(repo, lambda: ingest(client, clock, described), approve,
                   hold_before="UPDATE installed_packages") == (200, 409), "CorpDesk 가 제거됐다"


@postgres_only
@pytest.mark.parametrize("prepare", [batch_in_review, request_in_review])
def test_a_host_deleted_while_its_request_is_approved(repo, client, clock, approver, requester, prepare):
    approve = prepare(client, clock, approver, requester)
    assert overlap(repo, approve, lambda: delete_host(client, close_requests=True), hold_before="UPDATE software_requests") == (200, 200)
    details = [ok(client.get(f"/v1/software-requests/{item['id']}", headers=approver["headers"])) for item in requests(client, approver)]
    approvals = [approval["state"] for detail in details for approval in detail["approvals"]]
    assert approvals and set(approvals) == {"revoked"}, "삭제가 방금 난 승인도 거둔다"


@postgres_only
@pytest.mark.parametrize("submit", [request_use, request_one])
def test_a_host_deleted_while_its_use_is_requested(repo, client, approver, requester, submit):
    assert overlap(repo, lambda: submit(client, requester).status_code, lambda: delete_host(client, close_requests=True),
                   hold_before="INSERT INTO software_requests") == (201, 200)
    assert {item["status"] for item in requests(client, approver)} == {"withdrawn"}, "없는 호스트의 신청이 열린 채 남지 않는다"


@postgres_only
def test_a_request_that_is_being_saved_protects_its_host(repo, client, approver):
    """신청이 있는지는 접수가 끝나기를 기다린 뒤에 본다. 관리자의 신청이라 앞서 할당된 것이 없다."""
    assert overlap(repo, lambda: request_one(client, approver).status_code, lambda: delete_host(client),
                   hold_before="INSERT INTO software_requests") == (201, 409)
    assert repo.get_host("h1") is not None


@postgres_only
def test_a_host_deleted_while_its_tags_are_saved(repo, client):
    assert overlap(repo, lambda: save_tags(client, env="prod"), lambda: delete_host(client), hold_before="INSERT INTO host_tags") == (200, 200)
    assert repo.get_host("h1") is None


@postgres_only
def test_the_later_tags_win(repo, client):
    save_tags(client, env="old")
    assert overlap(repo, lambda: save_tags(client, env="a"), lambda: save_tags(client, env="b"), hold_before="INSERT INTO host_tags") == (200, 200)
    assert repo.host_detail("h1")["tags"] == {"env": "b"}


@postgres_only
def test_a_host_deleted_while_it_is_given_to_a_requester(repo, client, approver, requester):
    assert overlap(repo, lambda: give(client, approver, requester), lambda: delete_host(client, close_requests=True),
                   hold_before="INSERT INTO software_request_host_scopes") == (200, 200)
    assert repo.get_software_request_scope(requester["id"]) == []


@postgres_only
@pytest.mark.parametrize("change, left", [(lambda client, *_: delete_host(client, "h2", close_requests=True), []),
                                          (lambda client, *people: give(client, *people, "h2"), ["h2"])], ids=["delete-the-other", "assign-the-other"])
def test_the_history_of_an_assignment_follows_overlapping_changes(repo, client, clock, approver, requester, change, left):
    """서로를 보지 못하면 이력의 마지막 줄이 지금 맡은 서버와 달라진다."""
    IngestService(repo, clock).ingest(make_snapshot(host_id="h2", at=clock()))
    delete, change = (lambda: delete_host(client, close_requests=True)), partial(change, client, approver, requester)
    for first, second in ((delete, change), (change, delete)):
        assert give(client, approver, requester, "h1", "h2") == 200
        assert overlap(repo, first, second, hold_before="DELETE FROM software_request_host_scopes") == (200, 200)
        history = ok(client.get(f"/v1/software-request-scopes/{requester['id']}/history", headers=approver["headers"]))
        assert repo.get_software_request_scope(requester["id"]) == history[0]["new_host_ids"] == left
        assert [row["old_host_ids"] for row in history[:-1]] == [row["new_host_ids"] for row in history[1:]]
        for host_id in ("h1", "h2"):
            clock.advance(hours=1)
            IngestService(repo, clock).ingest(make_snapshot(host_id=host_id, at=clock()))


def test_pruning_spares_a_host_that_just_came_back(repo, clock, tmp_path):
    if repo._engine.dialect.name == "sqlite":  # 인메모리는 연결이 하나뿐이다
        repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path}/inventory.db")
    service = IngestService(repo, clock)
    service.ingest(make_snapshot(at=clock(), packages=[DESK]))
    clock.advance(days=200)
    silent, now = normalize_ts(clock() - timedelta(days=180)), normalize_ts(clock())
    assert overlap(repo, lambda: service.ingest(make_snapshot(at=clock())).status, lambda: repo.prune(now, hosts_before=silent)["hosts"],
                   hold_before="DELETE FROM installed_packages") == ("applied", 0)
    assert repo.get_host("h1") is not None and repo.prune(now, hosts_before="9999")["hosts"] == 1


# --- 그래도 난 교착 ---

@pytest.mark.parametrize("sqlstate", ["40P01", "40001"])
def test_a_transaction_the_db_gave_up_is_told_apart(sqlstate):
    from psycopg.errors import lookup
    from sqlalchemy.exc import OperationalError

    error = translate(OperationalError("SELECT 1", {}, lookup(sqlstate)("deadlock detected")))
    assert isinstance(error, DeadlockError) and isinstance(error, RepositoryBusyError)


@pytest.fixture
def give_up(repo, monkeypatch):
    """DB 가 다음 times 번의 트랜잭션을, method 까지 실행한 뒤 교착으로 취소한 것처럼 만든다."""
    def run(times, method="add_audit"):
        real, left = getattr(repo, method), [times]

        def flaky(*args, **kwargs):
            result = real(*args, **kwargs)
            if left[0]:
                left[0] -= 1
                raise DeadlockError("DB 가 겹친 요청을 취소했습니다")
            return result

        monkeypatch.setattr(repo, method, flaky)
    return run


@pytest.mark.parametrize("times, expected", [(1, 200), (2, 503)])
def test_a_cancelled_change_is_tried_once_more(repo, client, clock, give_up, times, expected):
    give_up(times, "add_events")
    assert ingest(client, clock, dpkg("CorpDesk", "2.0")) == expected
    for change in (lambda: save_tags(client, env="prod"), lambda: delete_host(client)):
        give_up(times)
        assert change() == expected
    assert (repo.get_host("h1") is None) == (times == 1)


@pytest.mark.parametrize("times, expected", [(1, 200), (2, 503)])
@pytest.mark.parametrize("prepare", [batch_in_review, request_in_review])
def test_a_cancelled_approval_is_tried_once_more(client, clock, approver, requester, give_up, prepare, times, expected):
    approve, newcomer = prepare(client, clock, approver, requester), create_user(client, "newcomer", "request")
    for change in (approve, lambda: give(client, approver, newcomer)):
        give_up(times)
        assert change() == expected


@pytest.mark.parametrize("times, expected", [(1, 201), (2, 503)])
@pytest.mark.parametrize("submit", [request_use, request_one])
def test_a_cancelled_request_is_tried_once_more(client, requester, give_up, submit, times, expected):
    give_up(times)
    assert submit(client, requester).status_code == expected
