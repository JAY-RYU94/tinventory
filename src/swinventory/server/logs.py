"""서버 로그의 형식과 접근 로그.

경로, 호스트 이름, 예외 문구처럼 바깥에서 온 글자가 로그에 섞인다. 그 글자로 기록을 지어내거나 터미널을 조작할 수 없게 하고,
예외 문구에 딸려 온 토큰과 비밀번호는 쓰기 직전에 가린다.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from datetime import datetime, timezone
from urllib.parse import quote

from swinventory.server.observe import RequestObserver, Served
from swinventory.server.timeutil import normalize_ts

LEVELS = ("critical", "error", "warning", "info", "debug")

# 글자의 수에 비례하는 시간에 끝나야 한다. 시작할 수 있는 자리마다 끝까지 훑는 식은 긴 주소 하나로 서버를 몇 초씩 멈춘다
_MASKS = (
    (re.compile(r"\b(bearer|basic)\s+[\w.~+/=-]{8,}", re.IGNORECASE | re.ASCII), r"\1 ***"),
    (re.compile(r"(?<![\w-])(?=[\w-]*eyJ)[\w-]+\.[\w-]+\.[\w-]*", re.ASCII), "***"),  # JWT
    (re.compile(r"(://[^\s/:@]*:)(?:(?!://)[^\s@])+@"), r"\1***@"),        # 주소 안의 비밀번호
    # 따옴표 안의 값은 닫는 따옴표까지 가린다. 비밀번호로 권하는 문장에는 공백과 쉼표가 있다
    (re.compile(r"((?:password|secret|api[_-]?key)(?:_(?:key|enc|hash|previous))*['\"]?\s*[=:]\s*)(?:(['\"])(?:\\.|(?!\2)[^\\\n])*\2?|[^\s'\"&;,]+)", re.IGNORECASE), r"\1\2***\2"),
)

_requests = logging.getLogger("swinventory.access")


def _shown(text: str) -> str:
    """제어 문자와 글자의 방향을 바꾸는 문자를 \\x1b 처럼 풀어 적는다."""
    return text if text.isprintable() else "".join(ch if ch.isprintable() else ch.encode("unicode_escape").decode() for ch in text)


class LineFormatter(logging.Formatter):
    """기록 하나는 UTC 시각으로 시작하는 한 줄이다. 예외의 원인처럼 이어지는 줄은 '  | ' 로 시작한다."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:  # noqa: N802 - logging 이 부르는 이름
        return normalize_ts(datetime.fromtimestamp(record.created, timezone.utc))

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        for pattern, masked in _MASKS:
            text = pattern.sub(masked, text)
        return "\n  | ".join(map(_shown, text.splitlines()))


def _thread_failed(failed: threading.ExceptHookArgs) -> None:
    name = failed.thread.name if failed.thread else "-"
    logging.getLogger("swinventory.server").error("스레드 %s 가 처리하지 못한 예외로 끝났습니다.", name,
                                                  exc_info=(failed.exc_type, failed.exc_value, failed.exc_traceback))


def configure(level: str = "info") -> None:
    """이 프로세스의 로그를 모두 한 형식으로 표준 오류에 쓴다. 부른 쪽이 이미 정해 두었으면 그대로 둔다."""
    if logging.getLogger().handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(LineFormatter())
    logging.basicConfig(level=level.upper(), handlers=[handler])
    logging.getLogger("httpx").setLevel(logging.WARNING)  # 보내는 요청의 주소를 쿼리까지 적는다
    threading.excepthook = _thread_failed  # 파이썬이 직접 찍으면 형식도 가림도 거치지 않는다


class AccessLog(RequestObserver):
    """요청마다 한 줄. 쿼리에는 검색어나 잘못 붙인 토큰이 있을 수 있어 적지 않는다."""

    def served(self, request: Served) -> None:
        # 컨테이너와 로드밸런서가 몇 초마다 부르는 상태 점검은 실패했을 때만 보인다
        level = logging.DEBUG if request.path == "/healthz" and request.status == 200 else logging.INFO
        who = json.dumps(request.sender.name, ensure_ascii=False) if request.sender else "-"
        _requests.log(level, "%s %s %d %dms %s %s", request.method, quote(request.path, safe="/:@!$&'()*+,;=~"), request.status,
                      request.seconds * 1000, request.address or "-", who)
