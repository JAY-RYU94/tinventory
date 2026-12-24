"""피드의 공통 뼈대(받기 → 해석 → 저장 → 상태 기록)와 외부에서 받은 값을 정리하는 규칙."""
from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, ClassVar, Literal

from swinventory.server.feeds.fetcher import FeedError
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

log = logging.getLogger("swinventory.feeds")

Report = Callable[[int, int], None]  # (끝낸 수, 전체 수)

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_CONTROL_OR_SURROGATE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")


@dataclass(frozen=True)
class FeedResult:
    """None 인 값은 저장돼 있던 것을 그대로 둔다. error 는 화면에 보여도 되는 문구만 담는다."""

    state: Literal["ok", "partial", "failed", "disabled"]
    records: int | None = None
    data_version: str | None = None
    error: str = ""


class BaseFeed(ABC):
    """한 번 돌리고 버린다. 실패는 예외가 아니라 결과로 돌려줘 다음 피드가 이어지게 한다."""

    source: ClassVar[str]  # 피드 상태의 키
    title: ClassVar[str]

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime]):
        self._repo = repo
        self._clock = clock
        self._started = ""  # 이번 실행을 시작한 시각. 저장하는 행과 상태에 같은 값을 쓴다

    def sync(self, report: Report) -> FeedResult:
        self._started = normalize_ts(self._clock())
        try:
            result = self._run(report)
        except FeedError as exc:
            log.warning("%s 동기화 실패: %s %s", self.title, exc, exc.detail)
            result = FeedResult("failed", error=str(exc))
        except Exception:  # noqa: BLE001 - 원인은 로그에만 남긴다. 예외 문구에는 주소나 값이 들어 있을 수 있다
            log.exception("%s 동기화 실패", self.title)
            result = FeedResult("failed", error="예상하지 못한 오류입니다. 서버 로그를 확인하세요.")
        self._repo.record_vulnerability_feed(
            self.source, result.state, self._started, self._started if result.state == "ok" else None,
            result.error, result.data_version, result.records)
        return result

    @abstractmethod
    def _run(self, report: Report) -> FeedResult: ...


class DownloadFeed[Payload, Rows](BaseFeed):
    """받은 묶음마다 해석해 바로 저장한다. 도중에 끊겨도 저장한 묶음은 남고 다음 실행은 나머지를 받는다."""

    def _run(self, report: Report) -> FeedResult:
        for rows in map(self._parse, self._fetch(report)):
            with self._repo.transaction():
                self._store(rows)
            del rows  # 다음 묶음을 받는 동안 쥐고 있지 않는다
        return self._finish()

    @abstractmethod
    def _fetch(self, report: Report) -> Iterator[Payload]:
        """트랜잭션 밖에서 돈다. 진행 상황도 여기서 알린다."""

    @abstractmethod
    def _parse(self, payload: Payload) -> Rows:
        """저장소에 닿지 않는 변환. 쓸 수 없는 자료는 FeedError 로 거절한다."""

    @abstractmethod
    def _store(self, rows: Rows) -> None:
        """묶음 하나를 저장한다. 호출자가 트랜잭션으로 감싼다."""

    @abstractmethod
    def _finish(self) -> FeedResult: ...


def clean_text(value: Any, limit: int) -> str:
    """제어문자와 짝 없는 서로게이트는 PostgreSQL 이 저장하지 못한다."""
    return _CONTROL_OR_SURROGATE.sub("", value).strip()[:limit] if isinstance(value, str) else ""


def clean_date(value: Any) -> str | None:
    try:
        return normalize_ts(value) if isinstance(value, str) else None
    except (ValueError, OverflowError):
        return None


def dicts(value: Any) -> list[dict[str, Any]]:
    """목록이어야 할 값에서 객체만 고른다. 부가 정보의 형식이 어긋나도 나머지는 쓴다."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def strings(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str) and item] if isinstance(value, list) else []


def clean_links(items: Any, source: str = "") -> list[dict[str, Any]]:
    """화면이 그대로 여는 주소라 http(s) 만 남긴다. 같은 주소는 한 번만 적는다."""
    links: dict[str, dict[str, Any]] = {}
    for item in dicts(items):
        url = clean_text(item.get("url"), 2000)
        if url.startswith(("https://", "http://")):
            links.setdefault(url, {"url": url, "source": source or clean_text(item.get("source"), 255)})
    return list(links.values())
