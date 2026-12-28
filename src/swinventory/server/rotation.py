"""저장된 비밀을 지금 암호화 키로 옮긴다. 다 옮기면 이전 암호화 키를 설정에서 지울 수 있다."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from swinventory.server.ai.config import AiConfigStore
from swinventory.server.audit import SYSTEM, AuditTrail, Recorder
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.secrets import SecretBox, SecretError
from swinventory.server.timeutil import normalize_ts

_AI = "AI 연결 설정"


@dataclass
class Rotated:
    reencrypted: int = 0
    unreadable: list[str] = field(default_factory=list)  # 어느 키로도 읽지 못해 그대로 둔 값이 있는 곳


class SecretRotation:
    """이미 지금 키로 된 값은 건드리지 않으므로 여러 번 실행해도 된다."""

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], box: SecretBox):
        self._repo, self._clock, self._box = repo, clock, box

    def run(self) -> Rotated:
        with self._repo.auth_lock():
            settings, members = self._ai_settings(), self._mfa_secrets()
        fields = self._repo.reencrypt()  # 행이 많아 나눠서 커밋한다. 그동안 로그인을 막지 않게 잠금 밖에서 한다
        result = Rotated(settings.reencrypted + members.reencrypted + fields.count, [*settings.unreadable, *members.unreadable, *sorted(fields.unreadable)])
        if result.reencrypted:
            record = Recorder(AuditTrail(self._repo, self._clock), SYSTEM)
            record("secrets.rotate", "setting", "encryption_key", after={"reencrypted": result.reencrypted, "unreadable": len(result.unreadable)})
        return result

    def _renewed(self, value: str, place: str, result: Rotated) -> str:
        try:
            renewed = self._box.renewed(value)
        except SecretError:
            result.unreadable.append(place)
            return value
        result.reencrypted += renewed != value
        return renewed

    def _ai_settings(self) -> Rotated:
        """그 사이에 관리자가 설정을 저장했으면 새로 저장한 것으로 다시 한다."""
        while True:
            result, stored = Rotated(), self._repo.get_setting(AiConfigStore.key)
            if stored is None:
                return result
            try:
                document = json.loads(stored)
            except ValueError:
                return Rotated(unreadable=[_AI])
            renewed = json.dumps(self._document(document, result))
            if not result.reencrypted or self._repo.replace_setting(AiConfigStore.key, stored, renewed, normalize_ts(self._clock())):
                return result

    def _document(self, value: Any, result: Rotated) -> Any:
        """이름이 _enc 로 끝나는 항목이 암호문이다. 다른 항목은 우연히 암호문처럼 생겨도 사용자가 입력한 글자다."""
        if isinstance(value, dict):
            return {key: self._renewed(item, _AI, result) if key.endswith("_enc") and item is not None else self._document(item, result)
                    for key, item in value.items()}
        return [self._document(item, result) for item in value] if isinstance(value, list) else value

    def _mfa_secrets(self) -> Rotated:
        result = Rotated()
        for member in self._repo.list_users():
            secret = self._repo.get_user(member["id"])["mfa_secret"]
            if secret is not None and (renewed := self._renewed(secret, f"{member['username']} 의 다중 인증", result)) != secret:
                self._repo.update_user(member["id"], {"mfa_secret": renewed})
        return result
