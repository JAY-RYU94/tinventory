"""자산 대장에 저장할 수 있는 값과 자산끼리 지켜야 하는 규칙(순수 로직, DB·HTTP 비의존).

화면에서 한 건을 저장할 때와 CSV 로 여러 건을 저장할 때 같은 규칙을 쓴다. 호스트명·도메인·시리얼의 형식은 가리지 않는다.
수집한 값을 그대로 등록할 수 있어야 하고, 이름이 틀리면 연결되지 않을 뿐이다.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Collection, Hashable, Iterable, Literal, Mapping

from pydantic import BaseModel, Field, ValidationInfo, field_validator
from pydantic_core import PydanticCustomError

from swinventory.server.assetview import canonical_ip

_SHOWN_ASSETS = 10    # 문구 하나에 늘어놓는 자산번호
_ASSET_NO_LENGTH = 64


class LedgerError(Exception):
    """대장에 반영할 수 없는 변경. 문구를 사용자에게 그대로 보여 준다."""


class InvalidAsset(LedgerError):
    """값이 규칙에 맞지 않는다."""


class AssetConflict(LedgerError):
    """다른 자산이 이미 차지했거나 그 사이에 바뀌었다."""


class AssetNotFound(LedgerError):
    def __init__(self, message: str = "자산을 찾을 수 없습니다. 이미 삭제됐을 수 있으니 목록을 새로 불러와 주세요."):
        super().__init__(message)


_LINE_END = re.compile(r"\r\n?|\n")
_GAP = re.compile(r"[\t\x0b\x0c]+")
_UNSEEN = re.compile(r"[\x00-\x1f\x7f\ufeff]")    # 제어문자와 BOM


def clean_value(field: str, text: str) -> str:
    """저장할 글자로 다듬는다. 보이지 않는 글자는 지우되, 탭과 줄바꿈은 앞뒤 말이 붙지 않게 공백으로 바꾼다. 비고의 줄은 그대로 둔다."""
    lines = [_UNSEEN.sub("", _GAP.sub(" ", line)) for line in _LINE_END.split(text)]
    if field == "note":
        return "\n".join(lines).strip()
    one_line = " ".join(filter(None, map(str.strip, lines)))
    return one_line.lower().strip(".") if field == "domain" else one_line


class AssetIn(BaseModel):
    """자산 한 건의 값. 저장은 전체 교체라서 빠진 선택 필드는 비워진다."""

    asset_no: str = Field(min_length=1, max_length=_ASSET_NO_LENGTH, description="자산번호(대소문자 무시 유일)")
    kind: Literal["physical", "virtual"]
    serial: str = Field(default="", max_length=128)
    hostname: str = Field(default="", max_length=255)
    domain: str = Field(default="", max_length=255)
    ip: str = Field(default="", max_length=45, description="관리 IP(대장 값). 수집된 IP 와 다르면 불일치로 표시")
    parent_asset_id: int | None = Field(default=None, ge=1, le=2**31 - 1, description="VM 이 올라간 물리 장비의 자산 id")
    host_id: str | None = Field(default=None, max_length=128, description="수집 호스트와 자동 연결이 안 될 때 관리자가 지정하는 명시 연결")
    note: str = Field(default="", max_length=500, description="여러 줄을 쓸 수 있다")
    primary_owner: str = Field(default="", max_length=128, description="정 담당자(계정 연결 없이 입력)")
    secondary_owner: str = Field(default="", max_length=128, description="부 담당자(계정 연결 없이 입력)")

    @field_validator("asset_no", "serial", "hostname", "domain", "ip", "host_id", "note", "primary_owner", "secondary_owner", mode="before")
    @classmethod
    def _clean(cls, value: Any, info: ValidationInfo) -> Any:
        return clean_value(info.field_name or "", value) if isinstance(value, str) else value

    @field_validator("asset_no")
    @classmethod
    def _asset_no_key_fits(cls, value: str) -> str:
        if len(value.casefold()) > _ASSET_NO_LENGTH:
            raise PydanticCustomError("asset_no_key", "자산번호가 너무 깁니다. 대소문자를 가리지 않으려고 ß 같은 글자는 두 글자(ss)로 셉니다. "
                                                      f"{_ASSET_NO_LENGTH}자 안으로 줄여 주세요.")
        return value

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        address = canonical_ip(value)
        if value and not address:
            raise PydanticCustomError("asset_ip", "IP 주소 형식이 아닙니다. 10.0.0.5 또는 2001:db8::5 처럼 입력해 주세요.")
        return address

    @field_validator("parent_asset_id")
    @classmethod
    def _parent_only_for_virtual(cls, value: int | None, info: ValidationInfo) -> int | None:
        if value is not None and info.data.get("kind") == "physical":
            raise PydanticCustomError("asset_parent", "물리 장비에는 상위 자산을 지정할 수 없습니다. 구분을 VM 으로 바꾸거나 상위 자산을 비워 주세요.")
        return value

    @field_validator("host_id")
    @classmethod
    def _host_id(cls, value: str | None) -> str | None:
        return value or None

    def values(self) -> dict[str, Any]:
        return self.model_dump(include=set(FIELDS))


FIELDS = tuple(AssetIn.model_fields)


class Ledger:
    """대장 전체와 색인. 바꿀 내용을 put 으로 모두 반영한 뒤 바뀐 자산마다 check 로 최종 상태를 검사한다."""

    def __init__(self, assets: Iterable[Mapping[str, Any]], host_ids: Collection[str]):
        self._assets: dict[int, Mapping[str, Any]] = {}
        self._holders: dict[tuple[str, Hashable], set[int]] = defaultdict(set)   # (열, 값) → 그 값을 가진 자산
        for asset in assets:
            self.put(asset["id"], asset)
        self._stored_links = {asset_id: asset["host_id"] for asset_id, asset in self._assets.items()}
        self._host_ids = host_ids

    @staticmethod
    def _keys(asset: Mapping[str, Any]) -> list[tuple[str, Hashable]]:
        found = {"asset_no": asset["asset_no"].casefold(), "host_id": asset["host_id"], "parent_asset_id": asset["parent_asset_id"]}
        return [(field, value) for field, value in found.items() if value is not None]

    def get(self, asset_id: int) -> Mapping[str, Any] | None:
        return self._assets.get(asset_id)

    def find(self, asset_no: str) -> int | None:
        return next(iter(self._holders.get(("asset_no", asset_no.casefold()), ())), None)

    def put(self, asset_id: int, values: Mapping[str, Any]) -> None:
        for key in self._keys(self._assets[asset_id]) if asset_id in self._assets else ():
            self._holders[key].discard(asset_id)
        self._assets[asset_id] = values
        for key in self._keys(values):
            self._holders[key].add(asset_id)

    def vms_on(self, asset_id: int) -> list[str]:
        return sorted(self._assets[child]["asset_no"] for child in self._holders.get(("parent_asset_id", asset_id), ()))

    def _other_holder(self, asset_id: int, field: str, value: Hashable) -> str | None:
        others = self._holders.get((field, value), set()) - {asset_id}
        return self._assets[min(others)]["asset_no"] if others else None

    def check(self, asset_id: int) -> None:
        asset = self._assets[asset_id]
        if taken := self._other_holder(asset_id, "asset_no", asset["asset_no"].casefold()):
            raise AssetConflict(f"이미 있는 자산번호입니다: {taken}. 다른 번호를 입력하거나 기존 자산을 수정해 주세요.")
        self._check_parent(asset_id, asset["parent_asset_id"])
        self._check_link(asset_id, asset["host_id"])
        if asset["kind"] != "physical" and (vms := self.vms_on(asset_id)):
            raise AssetConflict(f"이 장비 위에 등록된 VM 이 있어 가상으로 바꿀 수 없습니다: {listed(vms)}. VM 의 상위 자산을 먼저 바꿔 주세요.")

    def _check_link(self, asset_id: int, host_id: str | None) -> None:
        # 지정해 둔 호스트가 지워졌어도 다른 값은 고칠 수 있어야 하므로 새로 지정할 때만 있는지 본다
        if host_id is None or host_id == self._stored_links.get(asset_id):
            return
        if host_id not in self._host_ids:
            raise InvalidAsset("연결할 수집 호스트를 찾을 수 없습니다. 삭제됐거나 아직 수집되지 않은 호스트입니다. "
                               "다른 호스트를 고르거나 자동 연결로 바꿔 주세요.")
        if holder := self._other_holder(asset_id, "host_id", host_id):
            raise AssetConflict(f"이 호스트는 이미 자산 {holder} 에 연결돼 있습니다. 그 자산의 연결을 먼저 풀어 주세요.")

    def _check_parent(self, asset_id: int, parent_id: int | None) -> None:
        if parent_id is None:
            return
        if parent_id == asset_id:
            raise InvalidAsset("자기 자신을 상위 자산으로 지정할 수 없습니다. 다른 물리 장비를 골라 주세요.")
        parent = self._assets.get(parent_id)
        if parent is None:
            raise InvalidAsset("상위 자산으로 지정한 장비를 찾을 수 없습니다. 목록을 새로 불러와 다시 골라 주세요.")
        if parent["kind"] != "physical":
            raise InvalidAsset(f"상위 자산은 물리 장비여야 합니다. VM 으로 등록된 {parent['asset_no']} 대신 물리 장비를 골라 주세요.")


def listed(items: list[str]) -> str:
    rest = len(items) - _SHOWN_ASSETS
    return ", ".join(items[:_SHOWN_ASSETS]) + (f" 외 {rest}개" if rest > 0 else "")
