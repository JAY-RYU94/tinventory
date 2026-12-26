"""자산 대장을 동시에 바꿀 때: 검사한 대장이 저장할 때까지 그대로여서, 어떤 순서로 겹쳐도 규칙이 깨지지 않는다."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from itertools import count
from threading import Event

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.ingest import IngestService
from tests.server.access import STATIC, bearer
from tests.server.conftest import DATA_BOX, TEST_DB_URL, make_snapshot

ADMIN = bearer(STATIC["admin"])
AT = "2026-11-05T00:00:00.000000Z"


@pytest.fixture
def repos(repo, tmp_path):
    """같은 DB 를 쓰는 서버 프로세스 둘의 저장소. repo 는 PostgreSQL 의 표를 비우려고 받는다."""
    pair = [SqlInventoryRepository.from_url(TEST_DB_URL or f"sqlite:///{tmp_path / 'inventory.db'}", box=DATA_BOX) for _ in range(2)]
    yield pair
    for each in pair:
        each._engine.dispose()


@pytest.fixture
def servers(repos, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), admin_tokens=(STATIC["admin"],))
    return [TestClient(create_app(each, settings, clock=clock)) for each in repos]


@pytest.fixture
def overlap(repos, servers, monkeypatch):
    """첫 서버의 요청이 저장소의 after 를 times 번째로 부른 뒤 멈춘 사이에 둘째 서버로 요청을 보내고, 첫 요청을 잇는다.

    첫 요청이 대장을 잠그고 있으면(locked) 둘째는 기다려야 하므로 끼어들 틈만 준다. 아니면 둘째가 끝난 뒤에 잇는다."""
    def run(first, second, *, after="list_assets", times=1, locked=True):
        original, calls, paused, resume = getattr(repos[0], after), count(1), Event(), Event()

        def pausing(*args):
            result = original(*args)
            if next(calls) == times:
                paused.set()
                assert resume.wait(20)
            return result

        with monkeypatch.context() as patch, ThreadPoolExecutor(2) as pool:
            patch.setattr(repos[0], after, pausing)
            earlier = pool.submit(first, servers[0])
            assert paused.wait(20), earlier
            later = pool.submit(second, servers[1])
            wait([later], timeout=0.3 if locked else 20)
            resume.set()
            return earlier.result(40), later.result(40)
    return run


def create(asset_no, kind="physical", **values):
    return lambda server: server.post("/v1/assets", headers=ADMIN, json={"asset_no": asset_no, "kind": kind, **values})


def change(asset_id, asset_no, kind="physical", **values):
    return lambda server: server.put(f"/v1/assets/{asset_id}", headers=ADMIN, json={"asset_no": asset_no, "kind": kind, **values})


def remove(asset_id):
    return lambda server: server.delete(f"/v1/assets/{asset_id}", headers=ADMIN)


def load(*rows):
    return lambda server: server.post("/v1/assets/import", headers=ADMIN, json={"rows": list(rows)})


@pytest.fixture
def rack(servers):
    """VM 이 없는 물리 장비 P-1. id 는 1 이다."""
    return create("P-1")(servers[0]).json()


# --- 한 번에 하나만 ---
@pytest.mark.parametrize("processes", [1, 2])
def test_the_ledger_changes_one_at_a_time(repo, repos, processes):
    """repo 는 SQLite 면 스레드가 연결 하나를 같이 쓰는 인메모리 DB 다."""
    holder, other = [repo, repo] if processes == 1 else repos
    values = {"asset_no": "P-1", "kind": "physical", "serial": "", "hostname": "", "domain": "", "ip": "", "parent_asset_id": None, "host_id": None, "note": ""}

    def read_in_turn():
        with other.asset_transaction():
            return [asset["asset_no"] for asset in other.list_assets()]

    with ThreadPoolExecutor(1) as pool:
        with holder.asset_transaction():
            waiting = pool.submit(read_in_turn)
            assert not wait([waiting], timeout=0.3).done
            holder.create_asset(values, AT)
        assert waiting.result(20) == ["P-1"], "앞의 변경이 끝난 대장을 읽는다"


# --- VM 과 상위 장비 ---
NEW_VM, VM_ROW = create("V-1", "virtual", parent_asset_id=1), load({"asset_no": "V-1", "kind": "virtual", "parent_asset_no": "P-1"})
TO_VM, TO_VM_ROW, REMOVED = change(1, "P-1", "virtual"), load({"asset_no": "P-1", "kind": "virtual"}), remove(1)


@pytest.mark.parametrize("first, second, moment", [
    pytest.param(NEW_VM, TO_VM, {}, id="VM 등록 중에 상위 장비를 VM 으로"), pytest.param(TO_VM, NEW_VM, {}, id="상위 장비를 VM 으로 바꾸는 중에 VM 등록"),
    pytest.param(NEW_VM, REMOVED, {}, id="VM 등록 중에 상위 장비 삭제"), pytest.param(REMOVED, NEW_VM, {}, id="상위 장비 삭제 중에 VM 등록"),
    pytest.param(VM_ROW, TO_VM, {"locked": False}, id="VM 파일을 검사하는 중에 상위 장비를 VM 으로"),
    pytest.param(VM_ROW, REMOVED, {"locked": False}, id="VM 파일을 검사하는 중에 상위 장비 삭제"),
    pytest.param(VM_ROW, TO_VM_ROW, {"times": 2}, id="VM 파일을 저장하는 중에 상위 장비를 VM 으로 바꾸는 파일"),
    pytest.param(REMOVED, VM_ROW, {}, id="상위 장비 삭제 중에 VM 파일"),
])
def test_a_vm_never_ends_up_on_something_that_is_not_a_physical_asset(repos, rack, overlap, first, second, moment):
    responses = overlap(first, second, **moment)
    refused = [r.json()["detail"] for r in responses if r.status_code in (409, 422)]
    assert (len(refused), sum(r.is_success for r in responses)) == (1, 1), [r.text for r in responses]
    assert ("P-1" in refused[0] or "V-1" in refused[0] or "상위 자산" in refused[0]) and refused[0].endswith("요."), "무엇이 막는지 알려 준다"
    assets = {asset["id"]: asset for asset in repos[0].list_assets()}
    assert [assets[a["parent_asset_id"]]["kind"] for a in assets.values() if a["parent_asset_id"]] in ([], ["physical"])


# --- 같은 자산 ---
def test_only_one_of_two_edits_of_the_same_version_is_saved(repos, rack, overlap):
    mine, theirs = (change(1, "P-1", note=note, expected_revision=rack["revision"]) for note in ("내 값", "동료의 값"))
    saved, refused = overlap(mine, theirs)
    assert (saved.status_code, refused.status_code) == (200, 409) and "다른 사용자" in refused.json()["detail"]
    assert [(a["note"], a["revision"]) for a in repos[0].list_assets()] == [("내 값", rack["revision"] + 1)]
    gone, late = overlap(remove(1), change(1, "P-1", expected_revision=rack["revision"] + 1))
    assert (gone.status_code, late.status_code) == (200, 404) and late.json()["detail"].endswith("요.")
    deleted, updated, _ = entries = repos[0].list_audit()[1]
    assert [entry["action"] for entry in entries] == ["asset.delete", "asset.update", "asset.create"], "거절된 변경은 기록에도 없다"
    assert updated["detail"] == {"before": {"note": ""}, "after": {"note": "내 값"}} and deleted["detail"]["before"]["note"] == "내 값"


def test_the_same_number_is_registered_once(repos, overlap):
    saved, refused = overlap(create("A-1", note="먼저"), create("a-1", note="나중"))
    assert (saved.status_code, refused.status_code) == (201, 409) and "이미 있는 자산번호입니다: A-1" in refused.json()["detail"]
    assert [a["note"] for a in repos[0].list_assets()] == ["먼저"]


# --- 가져오기 ---
def test_a_file_is_checked_again_when_the_ledger_changed_while_it_was_being_checked(repos, servers, overlap):
    first, second, _ = (str(create(asset_no)(servers[0]).json()["revision"]) for asset_no in ("P-1", "P-2", "P-3"))
    rows = [{"asset_no": "P-1", "note": "내 메모", "revision": first}, {"asset_no": "P-2", "note": "내 메모", "revision": second}, {"asset_no": "P-9", "kind": "physical"}]
    refused, _ = overlap(load(*rows), change(2, "P-2", note="동료"), locked=False)
    assert refused.status_code == 409 and refused.json()["detail"].startswith("3행 P-2: 파일을 내려받은 뒤에"), "그 사이 바뀐 행을 바로 알려 준다"
    assert [(a["asset_no"], a["note"]) for a in repos[0].list_assets()] == [("P-1", ""), ("P-2", "동료"), ("P-3", "")]
    assert repos[0].list_audit()[0] == 4, "취소한 가져오기는 기록에도 없다"
    imported, _ = overlap(load(rows[0], rows[2]), change(3, "P-3", note="동료"), locked=False)
    assert imported.status_code == 200, "다른 자산이 바뀐 것은 문제가 아니다"
    assert [(a["asset_no"], a["note"]) for a in repos[0].list_assets()] == [("P-1", "내 메모"), ("P-2", "동료"), ("P-3", "동료"), ("P-9", "")]


def test_files_that_move_the_same_links_do_not_wait_for_each_other_forever(repos, servers, clock, overlap):
    """연결을 푸는 단계와 새 값을 쓰는 단계가 자산을 다른 순서로 잠그면 PostgreSQL 에서 교착이 나 한쪽이 이유를 모르는 503 을 받는다."""
    for host_id in ("h1", "h2", "h3"):
        IngestService(repos[0], clock).ingest(make_snapshot(host_id=host_id, hostname=host_id))
    create("P-1")(servers[0])
    create("P-9", host_id="h1")(servers[0])
    first = load({"asset_no": "P-1", "host_id": "h2"}, {"asset_no": "P-9", "host_id": "h3"})
    second = load({"asset_no": "P-1", "note": "x"}, {"asset_no": "P-9", "note": "y", "host_id": "h1"})
    assert [r.status_code for r in overlap(first, second, after="release_hosts")] == [200, 200]
    assert [(a["host_id"], a["note"]) for a in repos[0].list_assets()] == [("h2", "x"), ("h1", "y")]
