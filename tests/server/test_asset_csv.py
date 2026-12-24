"""자산 CSV: 내보낸 파일을 그대로 올리면 아무것도 바뀌지 않고, 고친 칸만 반영하며, 문제가 있으면 전부 취소한다."""
from __future__ import annotations

import csv
import io
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, text

from swinventory.common.models import HardwareInfo
from swinventory.server.api.csvutil import csv_response, unguarded
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo import schema as S
from tests.server.access import STATIC, bearer
from tests.server.conftest import hw, iface, make_snapshot

ADMIN, READ = bearer(STATIC["admin"]), bearer(STATIC["read"])
AT = "2026-11-05T00:00:00.000000Z"


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock))


def add(client, asset_no, kind="physical", **values):
    response = client.post("/v1/assets", headers=ADMIN, json={"asset_no": asset_no, "kind": kind, **values})
    assert response.status_code == 201, response.text
    return response.json()


def export(client, **params) -> list[dict[str, str]]:
    """내려받은 파일을 화면처럼 읽는다. 칸의 글자는 고치지 않는다."""
    response = client.get("/v1/assets", headers=READ, params={"format": "csv", **params})
    assert response.status_code == 200, response.text
    return list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"), newline="")))


def upload(client, rows, mode="upsert", status=200):
    numbered = [{"_line": line, **row} for line, row in enumerate(rows, 2)]
    response = client.post("/v1/assets/import", headers=ADMIN, json={"mode": mode, "rows": numbered})
    assert response.status_code == status, response.text
    return response.json() if status == 200 else response.json()["detail"]


def counts(result):
    return {key: result[key] for key in ("inserted", "updated", "unchanged", "skipped")}


def pick(rows, asset_no):
    return next(row for row in rows if row["asset_no"] == asset_no)


# --- 왕복 ---
@pytest.fixture
def ledger(client, service):
    """값의 모양이 저마다 다른 대장과, 자동·명시로 연결됐거나 등록되지 않았거나 지워진 서버."""
    service.ingest(make_snapshot(host_id="h1", hostname="web01", hardware=hw("physical", "SN-1", "web01.corp.example.com"),
                                 interfaces=[iface(addresses=("10.0.0.5/24",))]))
    service.ingest(make_snapshot(host_id="h2", hostname="=cmd|'/C calc'!A0", hardware=hw("virtual", "SN-2", "vm.corp.example.com", "vmware")))
    service.ingest(make_snapshot(host_id="h3", hostname="unregistered"))
    service.ingest(make_snapshot(host_id="h4", hostname="deleted"))
    rack = add(client, "P-1", serial="SN-1", note="랙 A3\n  이관 예정\n\n\"따옴표\", 쉼표", primary_owner="홍길동", secondary_owner="인프라팀")
    add(client, "V-1", kind="virtual", hostname="WEB-OLD", ip="10.9.9.9", host_id="h2", parent_asset_id=rack["id"])
    add(client, "=1+1", note="'=이미 따옴표", primary_owner="-", secondary_owner="@팀", serial="+82", hostname="''-x")
    add(client, "'P-3", note="- 첫째\n= 둘째", primary_owner="'작은따옴표'")
    add(client, "P-4", host_id="h4", hostname="회계서버", domain="본사.example.com", ip="2001:db8::5")
    assert client.delete("/v1/hosts/h4", headers=ADMIN).status_code == 200
    return rack


def test_uploading_the_exported_file_as_is_changes_nothing(client, repo, ledger):
    before, recorded = repo.list_assets(), repo.list_audit()[0]
    rows = export(client)
    assert {row["status"] for row in rows} == {"linked", "uncollected", "unregistered"}
    assert counts(upload(client, rows)) == {"inserted": 0, "updated": 0, "unchanged": 5, "skipped": 1}
    assert repo.list_assets() == before and repo.list_audit()[0] == recorded
    untouched = [row for row in rows if row["asset_no"]]
    assert counts(upload(client, untouched, mode="update")) == {"inserted": 0, "updated": 0, "unchanged": 5, "skipped": 0}
    assert repo.list_assets() == before


def test_values_stored_by_other_means_also_survive_the_round_trip(client, repo):
    """화면의 규칙을 거치지 않고 들어간 값도 고치지 않은 행이면 건드리지 않는다."""
    odd = {"kind": "physical", "serial": " SN ", "hostname": "깨진\ufffd이름", "domain": "UPPER.example.com", "ip": "예전 IP", "parent_asset_id": None,
           "host_id": None, "note": "탭\t과 \r\n줄바꿈 ", "primary_owner": "\t앞 탭", "secondary_owner": "'\t"}
    repo.create_asset({**odd, "asset_no": "깨진\ufffd번호"}, AT)
    before = repo.list_assets()
    assert counts(upload(client, export(client))) == {"inserted": 0, "updated": 0, "unchanged": 1, "skipped": 0}
    assert repo.list_assets() == before


def test_export_keeps_ledger_and_collected_values_apart(client, ledger):
    rows = export(client)
    rack, server = pick(rows, "P-1"), next(row for row in rows if not row["asset_no"])
    assert (rack["serial"], rack["hostname"], rack["ip"], rack["host_id"], rack["match_by"]) == ("SN-1", "", "", "", "serial")
    assert (rack["collected_hostname"], rack["collected_ips"], rack["collected_host_id"], rack["collected_kind"]) == ("web01", "10.0.0.5", "h1", "physical")
    assert pick(rows, "V-1")["host_id"] == "h2" and pick(rows, "V-1")["parent_asset_no"] == "P-1"
    assert (pick(rows, "P-4")["host_id"], pick(rows, "P-4")["collected_host_id"]) == ("h4", ""), "지금 없는 호스트를 지정한 것도 대장 값이다"
    filled = {column for column, text in server.items() if text}
    assert filled == {"status", "collected_host_id", "collected_hostname", "collected_kind"}, "등록하지 않은 서버는 대장 열이 비어 있다"


def test_only_edited_cells_are_saved(client, repo, ledger):
    before = {asset["asset_no"]: asset for asset in repo.list_assets()}
    rows = export(client)
    pick(rows, "P-1").update(primary_owner="김새담당", collected_hostname="무시", collected_serial="무시", status="무시", flags="무시")
    result = upload(client, rows)
    assert counts(result) == {"inserted": 0, "updated": 1, "unchanged": 4, "skipped": 1}
    assert result["rows"] == [{"line": 2 + rows.index(pick(rows, "P-1")), "asset_no": "P-1", "action": "updated"}]
    after = {asset["asset_no"]: asset for asset in repo.list_assets()}
    assert after["P-1"] == {**before["P-1"], "primary_owner": "김새담당", "revision": before["P-1"]["revision"] + 1}
    assert {no: asset for no, asset in after.items() if no != "P-1"} == {no: asset for no, asset in before.items() if no != "P-1"}
    entry = client.get("/v1/audit", headers=ADMIN).json()["items"][0]
    assert (entry["action"], entry["detail"]) == ("asset.update", {"before": {"primary_owner": "홍길동"}, "after": {"primary_owner": "김새담당"}})


def test_a_cell_written_differently_but_meaning_the_same_is_not_an_edit(client, repo):
    rack = add(client, "P-1")
    add(client, "V-1", kind="virtual", ip="2001:db8::5", domain="corp.example.com", note="랙 A3\n이관", parent_asset_id=rack["id"])
    respelled = {"asset_no": " V-1", "kind": "Virtual ", "ip": "2001:DB8:0::5", "domain": "CORP.example.com.", "note": "랙 A3\r\n이관\r\n", "parent_asset_no": "p-1"}
    assert counts(upload(client, [respelled])) == {"inserted": 0, "updated": 0, "unchanged": 1, "skipped": 0}
    upload(client, [{**respelled, "asset_no": "V-2"}])
    first, second = ({**asset, "id": 0, "asset_no": ""} for asset in repo.list_assets()[1:])
    assert first == second, "새로 추가할 때도 같은 표기로 저장한다"


@pytest.mark.parametrize("stored, resaved", [
    ("0012345", "12345"), ("201903210012345", "2.01903E+14"), ("120000000000", "1.2E+11"), ("100000000000", "1E+11"), ("1E5", "1.00E+05"), ("12e3", "12000"),
    ("3.10", "3.1"), ("12345678901234567890", "1.23456789012346E+019"), ("123456500000", "1.23457E+11"),
])
def test_numbers_rewritten_by_a_spreadsheet_are_not_edits(client, repo, stored, resaved):
    """엑셀에서 담당자만 고쳐 저장해도 숫자로 된 시리얼은 다른 글자가 된다."""
    add(client, stored, serial=stored)
    add(client, "V-1", kind="virtual", parent_asset_id=1, serial=stored)
    rows = export(client)
    pick(rows, "V-1").update(serial=resaved, parent_asset_no=resaved, primary_owner="김담당")
    assert counts(upload(client, rows)) == {"inserted": 0, "updated": 1, "unchanged": 1, "skipped": 0}
    vm = repo.list_assets()[1]
    assert (vm["serial"], vm["parent_asset_id"], vm["primary_owner"]) == (stored, 1, "김담당")
    pick(rows, stored)["asset_no"] = resaved
    assert "엑셀" in upload(client, rows, status=409), "자산번호는 어느 자산인지 알 수 없으므로 알려 준다"


@pytest.mark.parametrize("stored, typed", [
    ("12345", "0012345"), ("0012345", "12346"), ("3.1", "3.10"), ("3.14", "3.1"), ("SN0012", "12"), ("0012", ""), ("12", "1.3E+01"), ("1_0", "10"),
])
def test_a_different_number_is_an_edit(client, repo, stored, typed):
    add(client, "P-1", serial=stored)
    assert counts(upload(client, [{"asset_no": "P-1", "serial": typed}]))["updated"] == 1
    assert repo.list_assets()[0]["serial"] == typed


def test_columns_that_are_not_in_the_file_keep_their_values_and_blank_cells_clear_them(client, repo, ledger):
    upload(client, [{"asset_no": "p-1", "primary_owner": ""}, {"asset_no": "V-1", "parent_asset_no": "", "host_id": "", "ip": " 10.9.9.9 "}])
    rack, vm = repo.list_assets()[:2]
    assert (rack["asset_no"], rack["primary_owner"], rack["secondary_owner"], rack["serial"]) == ("p-1", "", "인프라팀", "SN-1")
    assert (vm["parent_asset_id"], vm["host_id"], vm["ip"], vm["hostname"]) == (None, None, "10.9.9.9", "WEB-OLD")


@pytest.mark.parametrize("text", ["=1+1", "'=1+1", "''=1+1", "'", "''", "'가", "+82-10", "-", "@팀", "\t탭", "\r", "'\t", "", "a=1", " =1", "첫째\n=둘째", "'첫째\n=둘째"])
def test_formula_guard_can_be_undone_exactly(text):
    cell = next(iter(csv.DictReader(io.StringIO(csv_response([{"값": text, "끝": "."}], ["값", "끝"], "x.csv").body.decode("utf-8-sig"), newline=""))))["값"]
    assert not cell.startswith(("=", "+", "-", "@", "\t", "\r")) and unguarded(cell) == text


# --- 그 사이 바뀐 자산 ---
def test_a_file_older_than_the_ledger_does_not_overwrite_someone_elses_change(client, repo):
    for no in ("P-1", "P-2", "P-3"):
        add(client, no, note="처음")
    rows = export(client)
    colleague = {"asset_no": "P-1", "kind": "physical", "note": "동료의 메모"}
    assert client.put("/v1/assets/1", headers=ADMIN, json=colleague).status_code == 200
    before = repo.list_assets()
    message = upload(client, rows, status=409)
    assert "2행" in message and "P-1" in message and "내려받은 뒤" in message and message.endswith("요.")
    pick(rows, "P-2")["note"] = "내 메모"
    upload(client, rows, status=409)
    assert repo.list_assets() == before, "고치지 않은 다른 행까지 모두 취소한다"
    assert counts(upload(client, rows[1:])) == {"inserted": 0, "updated": 1, "unchanged": 1, "skipped": 0}
    same = export(client)
    pick(same, "P-1")["revision"] = "1"
    assert counts(upload(client, same))["unchanged"] == 3, "지금 값과 같은 행은 바꿀 것이 없으니 revision 을 보지 않는다"


def test_revision_can_be_left_out_but_not_made_up(client, repo):
    add(client, "P-1")
    assert counts(upload(client, [{"asset_no": "P-1", "revision": "", "note": "직접 만든 파일"}]))["updated"] == 1
    assert "revision" in upload(client, [{"asset_no": "P-1", "revision": "둘", "note": "x"}], status=422)
    renumbered = upload(client, [{"asset_no": "P-100", "kind": "physical", "revision": "1"}], status=409)
    assert "P-100" in renumbered and "revision" in renumbered, "파일에서 자산번호를 바꾼 행이 새 자산으로 늘어나지 않는다"
    assert [asset["asset_no"] for asset in repo.list_assets()] == ["P-1"]


def test_change_made_while_importing_cancels_everything(client, repo, monkeypatch):
    for no in ("P-1", "P-2"):
        add(client, no)
    read = repo.list_assets

    def someone_saves_after_the_ledger_was_read(change):
        def patched():
            found = read()
            monkeypatch.setattr(repo, "list_assets", read)
            assert change().status_code < 300
            return found
        monkeypatch.setattr(repo, "list_assets", patched)

    someone_saves_after_the_ledger_was_read(lambda: client.put("/v1/assets/2", headers=ADMIN, json={"asset_no": "P-2", "kind": "physical", "note": "동료"}))
    rows = [{"asset_no": "P-1", "note": "내 메모"}, {"asset_no": "P-2", "note": "내 메모", "revision": "1"}, {"asset_no": "P-9", "kind": "physical"}]
    edited = upload(client, rows, status=409)
    assert "3행 P-2" in upload(client, rows, status=409), "다시 올리면 그 사이 바뀐 행을 알려 준다"
    someone_saves_after_the_ledger_was_read(lambda: client.post("/v1/assets", headers=ADMIN, json={"asset_no": "p-3", "kind": "physical"}))
    taken = upload(client, [{"asset_no": "P-1", "note": "내 메모"}, {"asset_no": "P-3", "kind": "physical"}], status=409)
    assert edited == taken and "다른 사용자" in taken and "다시 올려" in taken
    assert [(a["asset_no"], a["note"]) for a in repo.list_assets()] == [("P-1", ""), ("P-2", "동료"), ("p-3", "")]
    assert repo.list_audit()[0] == 4, "취소한 가져오기는 기록에도 없다"


def test_files_in_different_orders_are_saved_in_the_same_order(client, repo):
    """두 사람이 같은 자산을 서로 다른 순서로 올렸을 때 상대가 잡은 행을 서로 기다리면 한쪽은 이유를 모르는 오류(503)를 받는다."""
    upload(client, [{"asset_no": no, "kind": "physical"} for no in ("P-3", "p-2", "P-1")])
    assert [(a["id"], a["asset_no"]) for a in repo.list_assets()] == [(1, "P-1"), (2, "p-2"), (3, "P-3")]
    if repo._engine.dialect.name != "postgresql":
        pytest.skip("SQLite 는 쓰기를 하나씩 처리해 행을 따로 잠그지 않는다")
    lock = lambda asset_id: select(S.assets.c.id).where(S.assets.c.id == asset_id).with_for_update(skip_locked=True)  # noqa: E731
    with ThreadPoolExecutor(1) as pool, repo._engine.connect() as holder, repo._engine.connect() as other:
        holder.execute(lock(1))
        holding = {"pid": holder.execute(select(func.pg_backend_pid())).scalar_one()}
        importing = pool.submit(upload, client, [{"asset_no": no, "note": "고침"} for no in ("P-3", "P-2", "P-1")])
        deadline = time.monotonic() + 20
        while not other.execute(text("SELECT 1 FROM pg_locks WHERE NOT granted AND :pid = ANY(pg_blocking_pids(pid))"), holding).first():
            assert time.monotonic() < deadline, importing
            time.sleep(0.01)
        assert [other.execute(lock(asset_id)).scalar() for asset_id in (2, 3)] == [2, 3], "앞 자산을 기다리는 동안 뒤 자산을 잡고 있지 않는다"
        other.rollback()
        holder.rollback()
        assert counts(importing.result(20))["updated"] == 3


# --- 사라진 호스트, 등록하지 않은 서버 ---
def test_asset_linked_to_a_deleted_host_can_be_edited_by_csv(client, repo, ledger):
    rows = export(client)
    pick(rows, "P-4")["note"] = "창고로 옮김"
    assert counts(upload(client, rows))["updated"] == 1
    saved = next(asset for asset in repo.list_assets() if asset["asset_no"] == "P-4")
    assert (saved["note"], saved["host_id"]) == ("창고로 옮김", "h4")
    assert "호스트" in upload(client, [{"asset_no": "P-1", "host_id": "h4"}], status=422), "없는 호스트를 새로 지정할 수는 없다"


def test_rows_without_an_asset_number_are_skipped_only_when_the_ledger_columns_are_empty(client, repo, ledger):
    server = next(row for row in export(client) if not row["asset_no"])
    assert counts(upload(client, [server])) == {"inserted": 0, "updated": 0, "unchanged": 0, "skipped": 1}
    assert "자산번호" in upload(client, [{**server, "primary_owner": "담당자만 적음"}], status=422)
    registered = {**server, "asset_no": "P-9", "kind": "physical", "hostname": server["collected_hostname"]}
    assert counts(upload(client, [registered])) == {"inserted": 1, "updated": 0, "unchanged": 0, "skipped": 0}
    linked = pick(export(client), "P-9")
    assert (linked["status"], linked["match_by"], linked["host_id"]) == ("linked", "hostname", "")
    upload(client, [{**linked, "hostname": "", "host_id": linked["collected_host_id"]}])
    assert (pick(export(client), "P-9")["match_by"], repo.list_assets()[-1]["host_id"]) == ("explicit", "h3")


# --- 한 파일 안의 관계 ---
def test_assets_in_one_file_can_refer_to_each_other_in_any_order(client, repo):
    rows = [{"asset_no": "V-1", "kind": "virtual", "parent_asset_no": "p-1"}, {"asset_no": "V-2", "kind": "virtual", "parent_asset_no": "P-2"},
            {"asset_no": "P-1", "kind": "physical", "note": "새 장비"}, {"asset_no": "P-2", "kind": "physical"}, {"asset_no": "P-3", "kind": "physical"}]
    assert counts(upload(client, rows)) == {"inserted": 5, "updated": 0, "unchanged": 0, "skipped": 0}
    assets = {asset["asset_no"]: asset for asset in repo.list_assets()}
    assert [assets[vm]["parent_asset_id"] for vm in ("V-1", "V-2")] == [assets[rack]["id"] for rack in ("P-1", "P-2")]
    created = {e["target_id"]: e["detail"]["after"] for e in client.get("/v1/audit", headers=ADMIN).json()["items"]}
    expected = {str(asset["id"]): (no, asset["parent_asset_id"]) for no, asset in assets.items()}
    assert {target: (after["asset_no"], after["parent_asset_id"]) for target, after in created.items()} == expected, "기록에도 저장된 번호를 남긴다"
    moved = [{"asset_no": "V-1", "parent_asset_no": "P-9"}, {"asset_no": "P-1", "kind": "virtual", "parent_asset_no": "P-9"}, {"asset_no": "P-9", "kind": "physical"}]
    assert counts(upload(client, moved)) == {"inserted": 1, "updated": 2, "unchanged": 0, "skipped": 0}, "마지막 상태가 맞으면 받는다"


def test_two_assets_can_swap_their_linked_hosts(client, service, repo):
    for host_id in ("h1", "h2", "h3"):
        service.ingest(make_snapshot(host_id=host_id, hostname=host_id))
    for no, host_id in (("P-1", "h1"), ("P-2", "h2"), ("P-3", "h3")):
        add(client, no, host_id=host_id)
    rows = [{"asset_no": "P-1", "host_id": "h2"}, {"asset_no": "P-2", "host_id": "h1"}, {"asset_no": "P-3", "host_id": ""},
            {"asset_no": "P-4", "kind": "physical", "host_id": "h3"}]
    assert counts(upload(client, rows)) == {"inserted": 1, "updated": 3, "unchanged": 0, "skipped": 0}
    assert [(a["asset_no"], a["host_id"]) for a in repo.list_assets()] == [("P-1", "h2"), ("P-2", "h1"), ("P-3", None), ("P-4", "h3")]


# --- 거절하는 파일 ---
@pytest.mark.parametrize("rows, mode, status, words", [
    ([{"asset_no": "N-1", "kind": "server"}], "upsert", 422, ["2행", "N-1", "구분", "physical"]),
    ([{"asset_no": "N-1"}], "upsert", 422, ["구분"]),
    ([{"asset_no": "P-1", "kind": ""}], "upsert", 422, ["구분"]),
    ([{"asset_no": "P-1", "ip": "10.0.0.999"}], "upsert", 422, ["관리 IP", "10.0.0.5"]),
    ([{"asset_no": "P-1", "hostname": "h" * 256}], "upsert", 422, ["호스트명", "255자"]),
    ([{"asset_no": "P-1", "parent_asset_no": "P-2"}], "upsert", 422, ["상위 자산", "물리"]),
    ([{"asset_no": "V-1", "parent_asset_no": "없음"}], "upsert", 422, ["상위 자산", "없음"]),
    ([{"asset_no": "V-1", "parent_asset_no": "V-1"}], "upsert", 422, ["자기 자신"]),
    ([{"asset_no": "P-2", "kind": "virtual"}], "upsert", 409, ["V-1"]),
    ([{"asset_no": "P-1", "note": "a"}, {"asset_no": "p-1 ", "note": "b"}], "upsert", 422, ["3행 p-1", "2행", "자산번호"]),
    ([{"asset_no": "P-1", "note": "a", "_line": 0}, {"asset_no": "P-1", "note": "b", "_line": 0}], "upsert", 422, ["자산번호가 같습니다"]),
    ([{"asset_no": "P-1", "note": "a"}], "insert", 409, ["P-1"]),
    ([{"asset_no": "N-1", "kind": "physical"}], "update", 404, ["N-1"]),
    ([{"asset_no": "P-1", "primary_owner": "\ufffd\ufffd\ufffd"}], "upsert", 422, ["담당자(정)", "UTF-8"]),
    ([{"asset_no": "\ufffd\ufffd-1", "revision": "1"}, {"asset_no": "\ufffd\ufffd-1", "revision": "2"}], "upsert", 422, ["2행", "3행", "자산번호에", "UTF-8"]),
    ([{"asset_no": "P-1", "ip": "x"}, {"asset_no": "P-2", "ip": "y"}, {"asset_no": "V-1", "note": "정상"}], "upsert", 422, ["2행", "3행"]),
])
def test_a_file_with_a_problem_changes_nothing_and_says_what_to_fix(client, repo, rows, mode, status, words):
    add(client, "P-1")
    rack = add(client, "P-2")
    add(client, "V-1", kind="virtual", parent_asset_id=rack["id"])
    before, recorded = repo.list_assets(), repo.list_audit()[0]
    message = upload(client, rows, mode=mode, status=status)
    assert [word for word in words if word not in message] == [], message
    assert message.endswith("요.") and "Value error" not in message and "String should" not in message
    assert repo.list_assets() == before and repo.list_audit()[0] == recorded


def test_long_messages_are_cut(client):
    many = upload(client, [{"asset_no": f"N-{i}", "kind": "?"} for i in range(500)], status=422)
    assert "N-0" in many and "N-400" not in many and "외 490행" in many and len(many) < 2000
    long = upload(client, [{"asset_no": "가" * 100_000, "kind": "virtual"}, {"asset_no": "V-1", "kind": "virtual", "parent_asset_no": "나" * 100_000}], status=422)
    assert "자산번호: 64자" in long and "상위 자산" in long and len(long) < 1000
    add(client, "P-1", serial="1")
    assert upload(client, [{"asset_no": "P-1", "serial": "9" * 1_000_001}], status=422) == "2행 P-1: 시리얼: 128자까지 쓸 수 있습니다. 줄여서 적어 주세요."


# --- 큰 파일 ---
def test_queries_per_file_do_not_grow_with_its_rows(client, repo):
    """대장은 한 번만 읽고 저장과 감사 기록은 묶어서 한다. 행마다 쿼리를 보내면 5,000행에 수십 초가 걸리고 그동안 SQLite 는 수집을 막는다."""
    statements: list[str] = []
    listen = lambda conn, cursor, statement, *rest: statements.append(statement)  # noqa: E731
    event.listen(repo._engine, "before_cursor_execute", listen)

    def cost(rows) -> int:
        statements.clear()
        upload(client, rows)
        return len(statements)

    try:
        small, large = ([{"asset_no": f"{name}-{i}", "kind": "physical"} for i in range(count)] for name, count in (("S", 5), ("L", 300)))
        assert cost(small) == cost(large)
        small, large = ([{**row, "note": "고침"} for row in rows] for rows in (small, large))
        assert cost(small) == cost(large)
        cost(large)
        assert [s for s in statements if not s.lstrip().upper().startswith("SELECT")] == [], "바뀐 것이 없으면 쓰지 않는다"
    finally:
        event.remove(repo._engine, "before_cursor_execute", listen)


def test_a_rejected_file_never_opens_a_write_transaction(client, repo, monkeypatch):
    add(client, "P-1")
    opened = []
    begin = repo.transaction
    monkeypatch.setattr(repo, "transaction", lambda: opened.append(1) or begin())
    upload(client, [{"asset_no": "P-1", "note": "a"}, {"asset_no": "P-2", "kind": "?"}], status=422)
    assert opened == [], "형식 검증이 끝나기 전에 DB 를 잠그면 그동안 수집이 막힌다"
    upload(client, [{"asset_no": "P-1", "note": "a"}])
    assert opened


def test_collected_name_with_a_replacement_character_can_still_be_registered_one_by_one(client, service):
    service.ingest(make_snapshot(host_id="h1", hostname="깨진\ufffd이름", hardware=HardwareInfo("physical")))
    assert add(client, "P-1", hostname="깨진\ufffd이름")["hostname"] == "깨진\ufffd이름"
