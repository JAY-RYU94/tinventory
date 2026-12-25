"""자산 CSV 의 열과, 가져온 파일에서 실제로 고친 것만 골라내는 규칙(순수 로직, DB·HTTP 비의존).

한 파일에 대장 값과 수집값이 함께 있지만 가져오기는 대장 열만 읽는다. 내보낸 글자 그대로인 칸은 고치지 않은 것으로 보므로
내보낸 파일을 그대로 올리면 아무것도 바뀌지 않는다. 고친 행은 내려받은 뒤에 바뀌지 않았을 때(revision 이 같을 때)만 받는다.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Iterator, Literal, Mapping, Sequence

from pydantic import ValidationError

from swinventory.server.assetledger import AssetConflict, AssetIn, AssetNotFound, InvalidAsset, Ledger, LedgerError, clean_value
from swinventory.server.assetview import canonical_ip

Mode = Literal["upsert", "update", "insert"]

# 대장 열 → 오류 문구에 쓰는 이름
_LABELS = {"asset_no": "자산번호", "kind": "구분", "serial": "시리얼", "hostname": "호스트명", "domain": "도메인", "ip": "관리 IP",
           "parent_asset_no": "상위 자산", "host_id": "수집 호스트", "note": "비고", "primary_owner": "담당자(정)", "secondary_owner": "담당자(부)"}
LEDGER_COLUMNS = tuple(_LABELS)
_COLLECTED = ("host_id", "hostname", "kind", "virt", "domain", "serial", "ips")
EXPORT_COLUMNS = (*LEDGER_COLUMNS, "revision", "status", "match_by", "flags", *(f"collected_{name}" for name in _COLLECTED))
MAX_ROWS = 5000
_SHOWN_PROBLEMS, _SHOWN_LENGTH = 10, 64

# 엑셀은 숫자로 보이는 칸을 숫자로 바꿔 저장한다. 앞 0 과 소수점 아래 끝의 0 이 없어지고 12자리부터는 지수로 줄어든다(201903210012 → 2.01903E+11)
_NUMBER = re.compile(r"\d+(?:\.\d+)?(?:E[+-]?\d{1,3})?", re.ASCII | re.IGNORECASE)
_RESAVED_NUMBER = re.compile(r"(?:0|[1-9]\d*)(?:\.\d*[1-9])?|\d(?:\.\d{1,14})?(?P<power>E[+-]\d{2,3})", re.ASCII | re.IGNORECASE)


# --- 내보내기 ---
def _ledger_cells(asset: Mapping[str, Any], parent_asset_no: str | None) -> dict[str, str]:
    values = {**asset, "parent_asset_no": parent_asset_no}
    return {column: values[column] or "" for column in LEDGER_COLUMNS}


def _cells_in(ledger: Ledger, asset: Mapping[str, Any]) -> dict[str, str]:
    parent = ledger.get(asset["parent_asset_id"]) if asset["parent_asset_id"] else None
    return _ledger_cells(asset, parent["asset_no"] if parent else None)


def export_row(row: Mapping[str, Any], collected: Mapping[str, Any]) -> dict[str, Any]:
    """AssetBook.rows() 의 한 행. 등록하지 않은 서버는 대장 열이, 수집되지 않은 자산은 수집 열이 빈다."""
    asset = row["asset"]
    ledger = {**_ledger_cells(asset, row["parent_asset_no"]), "revision": asset["revision"]} if asset else {}
    return {**ledger, "status": row["status"], "match_by": row["match_by"], "flags": ";".join(row["flags"]),
            **{f"collected_{name}": ";".join(value) if name == "ips" else value for name, value in collected.items()}}


# --- 가져오기 ---
@dataclass(frozen=True)
class CsvRow:
    line: int
    asset_no: str
    cells: Mapping[str, str]    # 파일에 있는 대장 열만
    revision: str


@dataclass(frozen=True)
class Change:
    row: CsvRow
    asset_id: int                       # 새 자산은 계획 안에서만 쓰는 음수
    before: Mapping[str, Any] | None    # 새 자산이면 None
    shown: Mapping[str, str]            # 지금 대장에 보이는 글자. 새 자산이면 모두 빈다
    values: dict[str, Any]


@dataclass(frozen=True)
class ImportPlan:
    changes: list[Change]
    rows: list[dict[str, Any]]          # changes 마다 어느 행이 무엇을 어떻게 바꾸는지
    unchanged: int
    skipped: int


def _shown(text: str) -> str:
    """문구에 싣는 파일의 글자. 길이 검사를 하기 전의 값이라 자른다."""
    return text if len(text) <= _SHOWN_LENGTH else f"{text[:_SHOWN_LENGTH]}…"


class _Problems:
    """행마다 난 문제를 모아 한 번에 알린다. 하나씩 고쳐 다시 올리지 않게 한다."""

    def __init__(self) -> None:
        self._found: list[LedgerError] = []

    @contextmanager
    def of(self, row: CsvRow) -> Iterator[None]:
        try:
            yield
        except LedgerError as exc:
            self._found.append(type(exc)(f"{row.line}행 {_shown(row.asset_no) or '(자산번호 없음)'}: {exc}"))

    def raise_if_any(self) -> None:
        if self._found:
            rest = len(self._found) - _SHOWN_PROBLEMS
            more = [f"외 {rest}행도 확인해 주세요."] if rest > 0 else []
            raise type(self._found[0])("\n".join([*map(str, self._found[:_SHOWN_PROBLEMS]), *more]))


def plan_import(raw_rows: Sequence[Mapping[str, str | int]], mode: Mode, ledger: Ledger) -> ImportPlan:
    """파일을 대장과 비교해 바꿀 것을 정하고 최종 상태가 규칙에 맞는지 확인한다. ledger 는 바꾼 뒤의 상태가 된다."""
    rows, skipped = _read(raw_rows, ledger)
    ids = {row.asset_no.casefold(): ledger.find(row.asset_no) or -number for number, row in enumerate(rows, 1)}
    problems, changes = _Problems(), []
    for row in rows:
        with problems.of(row):
            if change := _change(row, ids, mode, ledger):
                changes.append(change)
    problems.raise_if_any()
    for change in changes:
        ledger.put(change.asset_id, change.values)
    for change in changes:
        with problems.of(change.row):
            ledger.check(change.asset_id)
    problems.raise_if_any()
    return ImportPlan(changes, [_described(change, ledger) for change in changes], unchanged=len(rows) - len(changes), skipped=skipped)


def _described(change: Change, ledger: Ledger) -> dict[str, Any]:
    after = _cells_in(ledger, change.values)
    return {"line": change.row.line, "asset_no": change.values["asset_no"], "action": "updated" if change.before else "inserted",
            "changes": {column: {"before": was, "after": after[column]} for column, was in change.shown.items() if was != after[column]}}


def _read(raw_rows: Sequence[Mapping[str, str | int]], ledger: Ledger) -> tuple[list[CsvRow], int]:
    if not raw_rows:
        raise InvalidAsset("가져올 행이 없습니다. 열 이름 아래에 자산을 한 행 이상 적어 주세요.")
    if len(raw_rows) > MAX_ROWS:
        raise InvalidAsset(f"한 번에 {MAX_ROWS:,}행까지 가져올 수 있습니다. 파일을 나눠 올려 주세요.")
    if not any("asset_no" in raw for raw in raw_rows):
        raise InvalidAsset("자산번호(asset_no) 열이 없습니다. 내보낸 파일의 열 이름을 바꾸지 말고 올려 주세요.")
    rows: dict[str, CsvRow] = {}    # 대소문자를 가리지 않는 자산번호 → 행
    skipped, problems = 0, _Problems()
    for position, raw in enumerate(raw_rows, 2):    # 1행은 머리글이다
        cells = {column: str(raw[column]) for column in LEDGER_COLUMNS if column in raw}
        line = raw.get("_line")
        row = CsvRow(line if isinstance(line, int) else position, clean_value("asset_no", cells.get("asset_no", "")), cells,
                     str(raw.get("revision", "")).strip())
        if not row.asset_no and not any(map(str.strip, cells.values())):
            skipped += 1    # 내보낸 파일에 있는, 아직 등록하지 않은 서버
            continue
        with problems.of(row):
            if not row.asset_no:
                raise InvalidAsset("자산번호가 비어 있습니다. 번호를 적거나 이 행을 빼 주세요.")
            if ledger.find(row.asset_no) is None:
                _require_readable({"asset_no": row.asset_no})    # 다른 번호도 깨지면 같아 보이고 대장에서 찾을 수 없다
            if same := rows.get(row.asset_no.casefold()):
                raise InvalidAsset(f"{same.line}행과 자산번호가 같습니다. 한 행만 남겨 주세요.")
            rows[row.asset_no.casefold()] = row
    problems.raise_if_any()
    return list(rows.values()), skipped


def _change(row: CsvRow, ids: Mapping[str, int], mode: Mode, ledger: Ledger) -> Change | None:
    asset_id = ids[row.asset_no.casefold()]
    before = ledger.get(asset_id)
    if before is None:
        if mode == "update":
            raise AssetNotFound("대장에 없는 자산번호입니다. 번호를 확인하거나, 새 자산도 추가하는 방식으로 가져와 주세요.")
        if row.revision:
            raise AssetConflict("대장에 없는 자산번호인데 revision 이 적혀 있습니다. 내려받은 뒤에 삭제됐거나 파일에서 번호가 바뀐 행입니다. "
                                "엑셀은 번호 앞의 0 을 지우거나 2024-01 같은 번호를 날짜로 바꾸기도 합니다. "
                                "번호는 자산 화면에서 바꾸고, 새 자산으로 추가하려면 revision 칸을 비워 주세요.")
    elif mode == "insert":
        raise AssetConflict("이미 있는 자산번호입니다. 이 행을 빼거나, 기존 자산도 수정하는 방식으로 가져와 주세요.")
    if before is None:
        shown, edited = dict.fromkeys(LEDGER_COLUMNS, ""), row.cells
    else:
        shown = _cells_in(ledger, before)
        edited = {column: text for column, text in row.cells.items() if not _is_same(_comparable(column, text), _comparable(column, shown[column]))}
        if not edited:
            return None
        _require_current(row, before)
    return Change(row, asset_id, before, shown, _validated(before, edited, ids, ledger))


def _is_same(cell: str, stored: str) -> bool:
    if cell == stored:
        return True
    resaved = _RESAVED_NUMBER.fullmatch(cell)
    if not resaved or not _NUMBER.fullmatch(stored):
        return False
    shown, number = Decimal(cell), Decimal(stored)
    if not resaved["power"]:
        return shown == number
    return abs(shown - number) <= Decimal(f"5E{shown.as_tuple().exponent - 1}")    # 보이는 끝자리에서 반올림한 값이다


def _comparable(column: str, text: str) -> str:
    value = clean_value(column, text)
    if column == "ip":
        return canonical_ip(value) or value
    return value.casefold() if column in ("kind", "parent_asset_no") else value


def _require_current(row: CsvRow, before: Mapping[str, Any]) -> None:
    if not row.revision:
        return
    if not row.revision.isdecimal():
        raise InvalidAsset("revision 은 내보낸 숫자를 그대로 두거나 비워 주세요.")
    if row.revision != str(before["revision"]):
        raise AssetConflict("파일을 내려받은 뒤에 대장에서 바뀐 자산입니다. CSV 를 다시 내려받아 고치거나 이 행을 빼고 올려 주세요.")


def _require_readable(cells: Mapping[str, str]) -> None:
    if broken := [_LABELS[column] for column, text in cells.items() if "\ufffd" in text]:
        raise InvalidAsset(f"{', '.join(broken)}에 깨진 글자(\ufffd)가 있습니다. 엑셀에서 'CSV UTF-8(쉼표로 분리)' 형식으로 다시 저장해 주세요.")


def _validated(before: Mapping[str, Any] | None, edited: Mapping[str, str], ids: Mapping[str, int], ledger: Ledger) -> dict[str, Any]:
    _require_readable(edited)
    values: dict[str, Any] = {**(before or {"kind": ""}), **edited}
    if "kind" in edited:
        values["kind"] = _comparable("kind", edited["kind"])
    if "parent_asset_no" in edited:
        values["parent_asset_id"] = _parent_id(clean_value("parent_asset_no", edited["parent_asset_no"]), ids, ledger)
    try:
        return AssetIn.model_validate(values).values()
    except ValidationError as exc:
        raise InvalidAsset(" ".join(_explain(error) for error in exc.errors())) from None


def _parent_id(asset_no: str, ids: Mapping[str, int], ledger: Ledger) -> int | None:
    if not asset_no:
        return None
    found = ids.get(asset_no.casefold()) or ledger.find(asset_no)
    if found is None:
        raise InvalidAsset(f"상위 자산 {_shown(asset_no)} 을(를) 대장과 이 파일에서 찾지 못했습니다. 번호를 확인하거나 그 장비의 행을 추가해 주세요.")
    return found


def _explain(error: Mapping[str, Any]) -> str:
    column = str(error["loc"][0]).replace("parent_asset_id", "parent_asset_no")
    if error["type"] == "string_too_long":
        reason = f"{error['ctx']['max_length']}자까지 쓸 수 있습니다. 줄여서 적어 주세요."
    elif error["type"] == "literal_error":
        reason = "physical(물리) 또는 virtual(VM)로 적어 주세요."
    else:
        reason = error["msg"]
    return f"{_LABELS[column]}: {reason}"
