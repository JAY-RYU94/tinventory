"""비밀번호와 인증 코드, 환경변수 토큰을 맞혀 보는 시도의 제한."""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import math
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from typing import Callable, Iterable

from fastapi import HTTPException

from swinventory.common.net import parse_ip
from swinventory.server.accounts.base import AccountPart
from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.repo.base import InventoryRepository

WINDOW_SECONDS = 900
MAX_PER_ADDRESS = 30
MAX_PER_USER_AND_ADDRESS = 5
MAX_PER_CONFIRMATION = 5
MAX_CODE_GUESSES = 10    # 비밀번호를 아는 사람이 시험할 수 있는 인증 코드의 수. 하루 내내 시험해도 맞힐 확률은 0.3%다
FREE_FAILURES = 5        # 사용자 전체의 실패가 이만큼 쌓이면 기다리게 한다
MAX_DELAY_SECONDS = 8.0
MAX_TOKEN_GUESSES = 100  # 한 주소가 틀린 토큰을 보낼 수 있는 횟수
MAX_PLACES = 10_000      # 틀린 토큰을 세는 주소의 수. 넘치면 가장 먼저 세기 시작한 것부터 잊는다

log = logging.getLogger("swinventory.server")


@dataclass(frozen=True)
class Counter:
    """실패를 세는 단위 하나. subject 는 주소마다 나눠 센 한 사용자의 횟수를 한꺼번에 지울 때 쓴다."""

    key: str
    subject: str
    limit: int


def place_of(address: str) -> str:
    """한 사람이 마음대로 바꿀 수 있는 주소는 한 곳으로 센다. IPv6 는 가입자마다 /64 를 준다."""
    try:
        ip = parse_ip(address)
    except ValueError:
        return address
    return str(ip if ip.version == 4 else ipaddress.ip_network((ip, 64), strict=False))


def too_many(reason: str, wait: int) -> HTTPException:
    return HTTPException(429, f"{reason} {math.ceil(wait / 60)}분 뒤 다시 시도하세요.", headers={"Retry-After": str(wait)})


class LoginLimits(AccountPart):
    """로그인 실패의 횟수. DB 에 두어 프로세스가 여럿이어도 함께 센다.

    막는 단위는 (사용자, 접속 주소)와 접속 주소다. 사용자 단위로 막으면 ID 만 아는 사람이 남의 로그인을 계속 막을 수 있으므로,
    사용자 전체의 횟수는 시도를 늦추는 데만 쓴다. 사용자와 주소는 서버의 키를 섞은 해시로 저장한다. ID 칸에 비밀번호를 잘못 넣는 사람이
    있고, 키 없는 해시는 DB 만 얻은 사람이 후보를 하나씩 넣어 보며 되찾는다.

    refusal 은 던지지 않고 돌려준다. 실패를 기록한 트랜잭션 안에서 던지면 그 기록도 취소된다."""

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], keys: SigningKeys):
        super().__init__(repo, clock)
        self._keys = keys

    @cached_property
    def _key(self) -> bytes:
        return self._keys.derive(b"swinventory.login-attempts.v1")

    def _digest(self, *parts: str) -> str:
        return hmac.digest(self._key, json.dumps(parts).encode(), "sha256").hex()

    def _by_address(self, address: str) -> Counter:
        return Counter(self._digest("address", place_of(address)), "", MAX_PER_ADDRESS)

    def _here(self, username: str, address: str) -> Counter:
        return Counter(self._digest("user and address", username, place_of(address)), self._digest("user", username), MAX_PER_USER_AND_ADDRESS)

    def _everywhere(self, username: str) -> Counter:
        return Counter(self._digest("user", username), self._digest("user", username), FREE_FAILURES)

    def _confirmation(self, username: str) -> Counter:
        return Counter(self._digest("confirmation", username), "", MAX_PER_CONFIRMATION)

    def _codes(self, username: str) -> Counter:
        return Counter(self._digest("code", username), "", MAX_CODE_GUESSES)

    def refusal(self, username: str, address: str) -> HTTPException | None:
        return self._refusal(self._by_address(address), self._here(username, address))

    def address_refusal(self, address: str) -> HTTPException | None:
        return self._refusal(self._by_address(address))

    def confirmation_refusal(self, username: str) -> HTTPException | None:
        return self._refusal(self._confirmation(username))

    def code_refusal(self, username: str) -> HTTPException | None:
        """비밀번호가 맞은 뒤에만 묻는다. 여러 주소에서 코드를 나눠 시험해도 막는다. 비밀번호를 모르는 사람은 이 한도를 채울 수 없다."""
        return self._refusal(self._codes(username))

    def _refusal(self, *counters: Counter) -> HTTPException | None:
        now = self.now()
        found = self.repo.login_failures([counter.key for counter in counters], now - WINDOW_SECONDS)
        left = [found[c.key][0] + WINDOW_SECONDS - now for c in counters if c.key in found and found[c.key][1] >= c.limit]
        return too_many("본인 확인에 여러 번 실패했습니다.", max(left)) if left else None

    def locked_until(self, usernames: Iterable[str]) -> dict[str, int]:
        """여러 번 틀려 막힌 곳이 있는 사용자와 모두 풀리는 시각(유닉스). 관리자가 초기화하면(forgive) 바로 풀린다."""
        limits: dict[str, tuple[str, int]] = {}
        for username in usernames:
            limits[self._digest("user", username)] = (username, MAX_PER_USER_AND_ADDRESS)
            limits.update({counter.key: (username, counter.limit) for counter in (self._confirmation(username), self._codes(username))})
        locked: dict[str, int] = {}
        for key, subject, started_at, count in self.repo.repeated_login_failures(MAX_PER_USER_AND_ADDRESS, self.now() - WINDOW_SECONDS):
            username, limit = limits.get(subject or key, ("", 0))
            if username and key != subject and count >= limit:  # 사용자 전체의 횟수(key 와 subject 가 같다)는 늦추기만 한다
                locked[username] = max(locked.get(username, 0), started_at + WINDOW_SECONDS)
        return locked

    def _count_of(self, counter: Counter) -> int:
        return self.repo.login_failures([counter.key], self.now() - WINDOW_SECONDS).get(counter.key, (0, 0))[1]

    def delay(self, username: str) -> float:
        """이 ID 의 비밀번호를 보기 전에 기다릴 시간. 모든 주소의 실패를 합해 늘린다."""
        counter = self._everywhere(username)
        over = self._count_of(counter) - counter.limit
        return 0 if over < 0 else min(MAX_DELAY_SECONDS, 2 ** over)  # 실수 2.0 의 거듭제곱은 1,024번부터 넘친다

    def failed(self, username: str, address: str) -> None:
        self._count(self._by_address(address), self._here(username, address), self._everywhere(username))

    def code_failed(self, username: str, address: str) -> None:
        """비밀번호는 맞고 코드가 틀렸다."""
        codes = self._codes(username)
        self.failed(username, address)
        self._count(codes)
        if self._count_of(codes) == codes.limit:
            log.warning("%s 로그인의 비밀번호는 맞고 인증 코드만 %d번 틀렸다. 비밀번호가 새어 나갔을 수 있다", username, codes.limit)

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

    def password_changed(self, username: str) -> None:
        """옛 비밀번호로 틀린 횟수는 뜻이 없다. 모든 주소에서 다시 시도할 수 있다.

        코드와 본인 확인의 횟수는 남긴다. 지우면 비밀번호를 아는 사람이 비밀번호를 바꿔 가며 코드를 끝없이 시험할 수 있다."""
        self.repo.clear_user_login_failures(self._digest("user", username))

    def forgive(self, username: str) -> None:
        """관리자가 초기화해 준 사용자는 막혀 있던 것도 모두 풀린다."""
        self.password_changed(username)
        for counter in (self._confirmation(username), self._codes(username)):
            self.repo.clear_login_failures(counter.key)


class TokenGuesses:
    """틀린 토큰을 보낸 주소와 횟수. 요청마다 DB 에 쓰면 토큰 없이도 DB 를 바쁘게 할 수 있어 프로세스 메모리에서 센다."""

    def __init__(self, clock: Callable[[], datetime]):
        self._clock = clock
        self._lock = threading.Lock()
        self._places: OrderedDict[str, tuple[int, int]] = OrderedDict()  # 주소 → (세기 시작한 시각, 횟수). 시작한 순서로 놓인다

    def __len__(self) -> int:
        return len(self._places)

    def _now(self) -> int:
        return int(self._clock().timestamp())

    def wait(self, address: str) -> int:
        """막힌 주소가 기다릴 시간(초). 막히지 않았으면 0."""
        with self._lock:
            started, count = self._places.get(place_of(address), (0, 0))
        return max(0, started + WINDOW_SECONDS - self._now()) if count >= MAX_TOKEN_GUESSES else 0

    def record(self, address: str) -> None:
        place, now = place_of(address), self._now()
        with self._lock:
            while self._places and next(iter(self._places.values()))[0] <= now - WINDOW_SECONDS:
                self._places.popitem(last=False)
            started, count = self._places.get(place, (now, 0))
            self._places[place] = (started, count + 1)
            if len(self._places) > MAX_PLACES:
                self._places.popitem(last=False)
        if count + 1 == MAX_TOKEN_GUESSES:
            log.warning("%s 에서 틀린 토큰이 %d번 들어왔다. %d분 동안 이 주소의 환경변수 토큰을 받지 않는다", place, MAX_TOKEN_GUESSES, WINDOW_SECONDS // 60)
