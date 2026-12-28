"""다중 인증: 인증 앱의 일회용 코드(RFC 6238 TOTP)와, 기기를 잃었을 때 쓰는 복구 코드."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime
from enum import Enum
from typing import Any, Callable

from swinventory.server.accounts.base import AccountPart
from swinventory.server.errors import CodedError
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.secrets import SecretBox, SecretError

SERVICE = "swinventory"  # 인증 앱의 목록에 보이는 이름
STEP_SECONDS = 30
CLOCK_DRIFT = 1          # 앞뒤로 더 받아 주는 단계의 수. 휴대전화와 서버의 시계는 조금씩 다르다
RECOVERY_CODES = 10


class CodeKind(Enum):
    APP = "인증 앱"
    RECOVERY = "복구 코드"


def one_time_code(secret: bytes, step: int, digits: int = 6) -> str:
    """30초마다 바뀌는 코드. SHA-1 과 6자리는 모든 인증 앱이 지원하는 조합이고, HMAC 은 SHA-1 의 충돌 약점과 무관하다."""
    digest = hmac.digest(secret, step.to_bytes(8, "big"), "sha1")
    start = digest[-1] & 0x0F
    number = int.from_bytes(digest[start:start + 4], "big") & 0x7FFF_FFFF
    return f"{number % 10 ** digits:0{digits}d}"


def _hash(recovery_code: str) -> str:
    return hashlib.sha256(recovery_code.encode()).hexdigest()  # 80비트 난수라 빠른 해시여도 맞힐 수 없다


class SecondFactor(AccountPart):
    """사용자 행의 mfa_* 열. 바꾸는 메서드는 계정 잠금 안에서 방금 읽은 사용자로 부른다."""

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], box: Callable[[], SecretBox]):
        super().__init__(repo, clock)
        self._box = box

    def register(self, user: dict[str, Any]) -> dict[str, str]:
        """인증 앱에 넣을 새 비밀. turn_on 을 부르기 전에는 로그인에 영향이 없다."""
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        self.repo.update_user(user["id"], {"mfa_secret": self._box().encrypt(secret), "mfa_last_step": 0})
        return {"secret": secret, "uri": f"otpauth://totp/{SERVICE}:{user['username']}?secret={secret}&issuer={SERVICE}"}

    def turn_on(self, user: dict[str, Any]) -> list[str]:
        """새 복구 코드. 해시만 저장하므로 다시 보여 줄 수 없다."""
        codes = [base64.b32encode(secrets.token_bytes(10)).decode() for _ in range(RECOVERY_CODES)]
        self.repo.update_user(user["id"], {"mfa_enabled_at": self.at(), "mfa_recovery_codes": json.dumps([_hash(code) for code in codes])})
        return ["-".join(re.findall("....", code)) for code in codes]

    def turn_off(self, user: dict[str, Any]) -> None:
        self.repo.update_user(user["id"], {"mfa_secret": None, "mfa_enabled_at": None, "mfa_recovery_codes": "[]"})

    @staticmethod
    def recovery_codes_left(user: dict[str, Any]) -> int:
        return len(json.loads(user["mfa_recovery_codes"]))

    def spend(self, user: dict[str, Any], code: str) -> CodeKind | None:
        """맞는 코드면 다시 쓸 수 없게 하고 그 종류를 준다. 틀리면 None."""
        code = re.sub(r"[\s-]", "", code).upper()
        if re.fullmatch("[0-9]{6}", code):
            return CodeKind.APP if self._spend_app_code(user, code) else None
        return CodeKind.RECOVERY if self._spend_recovery_code(user, code) else None

    def _spend_app_code(self, user: dict[str, Any], code: str) -> bool:
        try:
            secret = base64.b32decode(self._box().decrypt(user["mfa_secret"]))
        except SecretError:
            raise CodedError(503, "mfa_unavailable", "서버의 암호화 키가 바뀌어 인증 앱의 코드를 확인할 수 없습니다. "
                                                     "복구 코드를 입력하거나 관리자에게 다중 인증 초기화를 요청하세요.") from None
        now = self.now() // STEP_SECONDS
        shown = [step for step in range(now - CLOCK_DRIFT, now + CLOCK_DRIFT + 1) if hmac.compare_digest(one_time_code(secret, step), code)]
        if not shown or shown[-1] <= user["mfa_last_step"]:
            return False
        self.repo.update_user(user["id"], {"mfa_last_step": shown[-1]})
        return True

    def _spend_recovery_code(self, user: dict[str, Any], code: str) -> bool:
        stored = json.loads(user["mfa_recovery_codes"])
        left = [digest for digest in stored if not hmac.compare_digest(digest, _hash(code))]
        if len(left) == len(stored):
            return False
        self.repo.update_user(user["id"], {"mfa_recovery_codes": json.dumps(left)})
        return True
