"""로그인 실패 제한. 횟수는 DB 에 두어 프로세스가 여럿이어도 함께 센다.

막는 단위는 (사용자, 접속 주소)와 접속 주소다. 사용자 단위로 막으면 ID 만 아는 사람이 남의 로그인을 계속 막을 수 있으므로,
사용자 전체의 횟수는 시도를 늦추는 데만 쓴다. 키는 해시로 저장한다. ID 칸에 비밀번호를 잘못 넣는 사람이 있다.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass

from fastapi import HTTPException

from swinventory.server.accounts.base import AccountPart

WINDOW_SECONDS = 900
MAX_PER_ADDRESS = 30
MAX_PER_USER_AND_ADDRESS = 5
MAX_PER_CONFIRMATION = 5
FREE_FAILURES = 5        # 사용자 전체의 실패가 이만큼 쌓이면 기다리게 한다
MAX_DELAY_SECONDS = 8.0


@dataclass(frozen=True)
class Counter:
    """실패를 세는 단위 하나. subject 는 비밀번호가 바뀐 사용자의 횟수를 한꺼번에 지울 때 쓴다."""

    key: str
    subject: str
    limit: int


def _digest(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def place_of(address: str) -> str:
    """한 사람이 마음대로 바꿀 수 있는 주소는 한 곳으로 센다. IPv6 는 가입자마다 /64 를 준다."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    return str(ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False))


class LoginLimits(AccountPart):
    """refusal 은 이미 막힌 시도의 응답, failed 는 실패 기록이다. 기록은 던지는 예외와 함께 취소되지 않게 잠금을 나온 뒤에 던진다."""

    @staticmethod
    def _by_address(address: str) -> Counter:
        return Counter(_digest("address", place_of(address)), "", MAX_PER_ADDRESS)

    @staticmethod
    def _here(username: str, address: str) -> Counter:
        return Counter(_digest("user and address", username, place_of(address)), _digest("user", username), MAX_PER_USER_AND_ADDRESS)

    @staticmethod
    def _everywhere(username: str) -> Counter:
        return Counter(_digest("user", username), _digest("user", username), FREE_FAILURES)

    @staticmethod
    def _confirmation(username: str) -> Counter:
        return Counter(_digest("confirmation", username), _digest("user", username), MAX_PER_CONFIRMATION)

    def refusal(self, username: str, address: str) -> HTTPException | None:
        return self._refusal(self._by_address(address), self._here(username, address))

    def address_refusal(self, address: str) -> HTTPException | None:
        return self._refusal(self._by_address(address))

    def confirmation_refusal(self, username: str) -> HTTPException | None:
        return self._refusal(self._confirmation(username))

    def _refusal(self, *counters: Counter) -> HTTPException | None:
        now = self.now()
        found = self.repo.login_failures([counter.key for counter in counters], now - WINDOW_SECONDS)
        left = [found[c.key][0] + WINDOW_SECONDS - now for c in counters if c.key in found and found[c.key][1] >= c.limit]
        if not left:
            return None
        return HTTPException(429, f"비밀번호 확인에 여러 번 실패했습니다. {math.ceil(max(left) / 60)}분 뒤 다시 시도하세요.", headers={"Retry-After": str(max(left))})

    def delay(self, username: str) -> float:
        """이 ID 의 비밀번호를 보기 전에 기다릴 시간. 모든 주소의 실패를 합해 늘린다."""
        counter = self._everywhere(username)
        _, count = self.repo.login_failures([counter.key], self.now() - WINDOW_SECONDS).get(counter.key, (0, 0))
        return 0.0 if count < counter.limit else min(MAX_DELAY_SECONDS, 2.0 ** (count - counter.limit))

    def failed(self, username: str, address: str) -> None:
        self._count(self._by_address(address), self._here(username, address), self._everywhere(username))

    def malformed(self, address: str) -> None:
        self._count(self._by_address(address))

    def confirmation_failed(self, username: str) -> None:
        self._count(self._confirmation(username))

    def _count(self, *counters: Counter) -> None:
        now = self.now()
        for counter in counters:
            self.repo.add_login_failure(counter.key, counter.subject, now, now - WINDOW_SECONDS)

    def passed(self, username: str, address: str) -> None:
        """이 주소에서 이 ID 로 틀린 것만 잊는다. 주소의 횟수까지 지우면 계정 하나로 남의 비밀번호를 끝없이 시험할 수 있다."""
        self.repo.clear_login_failures(self._here(username, address).key)

    def forget(self, username: str) -> None:
        """비밀번호가 바뀌면 옛 비밀번호로 틀린 횟수는 뜻이 없다. 모든 주소에서 다시 시도할 수 있다."""
        self.repo.clear_user_login_failures(_digest("user", username))
