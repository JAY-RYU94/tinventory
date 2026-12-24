"""로그인한 곳: 접속 주소와, 목록에서 알아볼 수 있게 줄인 브라우저 이름."""
from __future__ import annotations

from dataclasses import dataclass

# 앞에 있는 것이 이긴다. 크롬 계열은 자기 이름에 Chrome 과 Safari 를 함께 적는다
_BROWSERS = (("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"), ("OPR/", "Opera"), ("Whale/", "Whale"), ("SamsungBrowser/", "Samsung Internet"),
             ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"), ("Chrome/", "Chrome"), ("CriOS/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("CrOS", "ChromeOS"),
            ("Macintosh", "macOS"), ("Linux", "Linux"))


@dataclass(frozen=True)
class Origin:
    address: str
    browser: str

    @classmethod
    def of(cls, address: str, user_agent: str) -> "Origin":
        """User-Agent 는 누구나 지어낼 수 있으므로 그대로 싣지 않고, 아는 이름만 골라 적는다."""
        known = (next((name for mark, name in table if mark in user_agent), "") for table in (_BROWSERS, _SYSTEMS))
        return cls(address, " · ".join(filter(None, known)) or "알 수 없는 프로그램")
