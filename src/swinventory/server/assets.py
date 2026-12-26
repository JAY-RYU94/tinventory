"""자산 서비스: 저장소에서 대장·호스트·장비 정보를 읽어 AssetBook 을 만들고, 다른 목록에 자산 열을 붙인다."""
from __future__ import annotations

from typing import Any, Iterable, Iterator

from swinventory.server.assetview import AssetBook
from swinventory.server.repo.base import InventoryRepository

# 호스트 목록류에 붙이는 열(상세 필드는 /v1/assets·호스트 상세에서 본다)
_LIST_COLUMNS = ("asset_id", "asset_no", "kind", "kind_source", "virt", "domain")


class AssetService:
    def __init__(self, repo: InventoryRepository, visible: frozenset[str] | None = None):
        """visible 은 볼 수 있는 서버다. 그때도 repo 는 전체를 읽는 것이어야 한다. 연결은 대장과 서버를 모두 보고 정한다."""
        self._repo = repo
        self._visible = visible

    def book(self) -> AssetBook:
        assets, hosts = self._repo.list_assets(), self._repo.host_addresses()
        gone = {a["host_id"] for a in assets if a["host_id"]} - {h["host_id"] for h in hosts}
        book = AssetBook(assets, hosts, self._repo.list_hardware(), {h["host_id"]: h["ips"] for h in hosts},
                         deleted_hostnames=self._repo.deleted_hostnames(gone) if gone else None)
        return book if self._visible is None else book.visible_to(self._visible)

    def annotate(self, rows: Iterable[dict[str, Any]], book: AssetBook | None = None) -> list[dict[str, Any]]:
        """host_id 를 가진 행에 자산 열을 붙인다. 자산이 없어도 수집된 값(kind 등)이 채워지고 asset_no 만 None 이다."""
        book = book or self.book()
        out = list(rows)
        for r in out:
            view = book.host_view(r["host_id"])
            r.update({c: view[c] for c in _LIST_COLUMNS})
            r["asset_flags"] = view["flags"]
        return out

    def annotated(self, rows: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """annotate 와 같되 한 행씩 넘긴다. 행을 읽기 전에 대장을 읽어 두어 DB 연결을 둘 쥐지 않는다."""
        book = self.book()
        for row in rows:
            yield from self.annotate([row], book)
