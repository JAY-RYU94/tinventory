"""비밀번호의 해시와 규칙, 그 계산이 도는 자리."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from typing import Callable, TypeVar

import anyio
from anyio import to_thread
from anyio.lowlevel import RunVar
from fastapi import HTTPException

T = TypeVar("T")
ITERATIONS = 600_000
WORKERS = max(1, min(4, (os.process_cpu_count() or 2) // 2))  # 동시에 도는 계산. 나머지 코어는 다른 요청의 몫이다
QUEUE_SECONDS = 10.0  # 계산할 차례를 기다리는 시간

_turns: RunVar[anyio.CapacityLimiter] = RunVar("password_turns")


async def compute(work: Callable[..., T], *args: object) -> T:
    """비밀번호를 계산하는 일을 정해진 수의 스레드에서만 돌린다.

    계산 하나가 코어 하나를 수백 ms 쓴다. 다른 요청과 같은 스레드를 쓰면 로그인이 몰릴 때 나머지 요청이 모두 기다린다."""
    try:
        turns = _turns.get()
    except LookupError:
        turns = anyio.CapacityLimiter(WORKERS)
        _turns.set(turns)
    with anyio.move_on_after(QUEUE_SECONDS):  # 차례를 기다리는 동안에만 끊긴다. 시작한 일은 끝까지 간다
        return await to_thread.run_sync(work, *args, limiter=turns)
    raise HTTPException(503, "비밀번호를 확인할 요청이 몰려 있습니다. 잠시 뒤 다시 시도하세요.", headers={"Retry-After": "5"})


def password_hash(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest}"


def password_matches(password: str, encoded: str) -> bool:
    """encoded 가 비었거나 읽을 수 없어도 같은 계산을 한다. 건너뛰면 응답 시간으로 ID 가 있는지 알 수 있다."""
    try:
        scheme, rounds, salt, expected = encoded.split("$")
        salt_bytes, expected_bytes = bytes.fromhex(salt), bytes.fromhex(expected)
        usable = scheme == "pbkdf2_sha256" and int(rounds) == ITERATIONS and len(salt_bytes) == 16 and len(expected_bytes) == 32
    except ValueError:
        usable = False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt_bytes if usable else bytes(16), ITERATIONS)
    return usable and hmac.compare_digest(actual, expected_bytes)


def check_password(password: str) -> None:
    if not 12 <= len(password) <= 128 or any(ord(c) < 32 or ord(c) == 127 for c in password):
        raise HTTPException(422, "비밀번호는 제어문자 없이 12~128자로 입력하세요.")
