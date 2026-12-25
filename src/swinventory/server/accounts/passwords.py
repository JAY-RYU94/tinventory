"""비밀번호의 해시와 규칙, 그 계산이 도는 자리."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from typing import Callable, TypeVar

import anyio
from anyio import to_thread
from anyio.lowlevel import RunVar
from fastapi import HTTPException

from swinventory.server.errors import CodedError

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
    raise CodedError(503, "busy", "비밀번호를 확인할 요청이 몰려 있습니다. 잠시 뒤 다시 시도하세요.", {"Retry-After": "5"})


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
    """저장하고 비교할 수 있는 값인가. 쓰이지 않고 남은 설정값에는 이것만 확인한다."""
    if not 12 <= len(password) <= 128 or re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", password):
        raise HTTPException(422, "비밀번호는 제어문자 없이 12~128자로 입력하세요.")


# 비밀번호로 먼저 떠올리는 말. 맞혀 보는 쪽도 이것부터 넣는다. 영문 자판으로 친 한국어도 넣는다(qlalfqjsgh = 비밀번호)
_COMMON = """
    password passwd pass admin administrator root user guest login welcome hello letmein changeme secret master default
    test temp iloveyou monkey dragon tiger sunshine princess superman football baseball computer internet server system
    company office manager korea seoul spring summer autumn winter january february march april june july august
    september october november december
    비밀번호 관리자 안녕하세요 사랑해 대한민국 qlalfqjsgh rhksflwk dkssudgktpdy tkfkdgo eogksalsrnr
    q1w2e3r4t5y6 q1w2e3r4 a1b2c3d4e5f6 a1b2c3d4 147258369 159753 159357
""".split()
_WORDS = re.compile("|".join([*sorted(_COMMON, key=len, reverse=True), "(?:19|20)[0-9]{2}"]))
_LOOKALIKES = str.maketrans("@4310$5!7", "aaeiossit")
_ROWS = ("01234567890", "!@#$%^&*()_+", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm", "가나다라마바사아자차카타파하",
         "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/", "1q2w3e4r5t6y7u8i9o0p")
_NEIGHBOURS = {pair for row in _ROWS for line in (row, row[::-1]) for pair in zip(line, line[1:])}
_ENOUGH_CHARACTERS = 5


def _hard_to_guess(password: str) -> set[str]:
    """흔한 말과, 바로 앞 글자를 되풀이하거나 자판·순서대로 이어지는 글자를 빼고 남는 글자들."""
    text = password.lower()
    plain = text.translate(_LOOKALIKES)
    left: set[str] = set()
    at = 0
    while at < len(text):
        word = _WORDS.match(text, at) or _WORDS.match(plain, at)
        if word:
            at = word.end()
            continue
        if at == 0 or (text[at] != text[at - 1] and (text[at - 1], text[at]) not in _NEIGHBOURS):
            left.add(text[at])
        at += 1
    return left


def _letters(text: str) -> str:
    return re.sub(r"[\W_]", "", text.lower())


def check_new_password(password: str, username: str) -> None:
    """새로 정하는 비밀번호의 규칙. 대문자나 기호를 섞으라고 요구하지는 않는다. 그런 규칙은 Password1! 같은 값만 늘린다."""
    check_password(password)
    letters, name = _letters(password), _letters(username)
    if len(name) > 2 and name in letters:
        raise HTTPException(422, "비밀번호에 사용자 ID 를 넣을 수 없습니다.")
    if "swinv" in letters:
        raise HTTPException(422, "비밀번호에 제품 이름(swinventory)을 넣을 수 없습니다.")
    if len(_hard_to_guess(password)) < _ENOUGH_CHARACTERS:
        raise HTTPException(422, "쉽게 맞힐 수 있는 비밀번호입니다. 흔히 쓰는 말, 이어지는 숫자나 자판, 같은 글자의 되풀이 대신 "
                                 "서로 관계없는 낱말을 여러 개 이어 보세요.")
