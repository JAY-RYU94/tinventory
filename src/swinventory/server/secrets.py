"""설정에 들어가는 비밀(AI API 키 등)의 at-rest 암호화. Fernet 암호문 앞에 `enc:v1:` 를 붙인다.

키는 SWINV_SECRET_KEY 나 키 파일 하나다. SWINV_SECRET_KEY_PREVIOUS 의 이전 키는 읽을 때만 쓴다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import tempfile
from pathlib import Path
from typing import Iterable, Mapping

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"
KEY_HINT = "openssl rand -base64 32 | tr '+/' '-_'"  # .env 를 적는 컴퓨터에는 cryptography 가 없을 수 있다


class SecretError(RuntimeError):
    """메시지에는 키·평문을 싣지 않는다."""


def listed(raw: str | None) -> tuple[str, ...]:
    """쉼표로 이은 환경변수의 항목."""
    return tuple(part.strip() for part in (raw or "").split(",") if part.strip())


def key_file(env: Mapping[str, str]) -> Path:
    return Path(env.get("SWINV_SECRET_FILE") or Path.home() / ".swinventory" / "secret.key")


def has_key(env: Mapping[str, str]) -> bool:
    return bool(env.get("SWINV_SECRET_KEY")) or key_file(env).exists()


def unlisted_key_file(env: Mapping[str, str]) -> Path | None:
    """SWINV_SECRET_KEY 를 쓰는데 다른 키가 든 키 파일이 남아 있고, 그 키를 이전 키로 적지 않았으면 그 파일."""
    if not env.get("SWINV_SECRET_KEY"):
        return None
    path = key_file(env)
    try:
        in_file = path.read_text("ascii").strip()
    except (OSError, ValueError):
        return None
    return None if in_file in (env["SWINV_SECRET_KEY"], *listed(env.get("SWINV_SECRET_KEY_PREVIOUS"))) else path


class SecretBox:
    def __init__(self, key: bytes | str, previous: Iterable[bytes | str] = ()):
        """새 값은 언제나 key 로 암호화하고, previous 는 이미 저장된 값을 읽을 때만 쓴다."""
        keys = (key, *previous)
        try:
            self._keys = tuple(base64.urlsafe_b64decode(k) for k in keys)
            self._current, *self._previous = (Fernet(k) for k in keys)
        except (ValueError, TypeError):
            raise SecretError(f"SWINV_SECRET_KEY 는 Fernet 키여야 합니다. 생성: {KEY_HINT}") from None

    @classmethod
    def from_env(cls, env: Mapping[str, str], *, create: bool = True) -> "SecretBox":
        """SWINV_SECRET_KEY 가 없으면 키 파일을 쓰고, 파일도 없으면 만든다. 서버가 아닌 명령은 만들지 않는다(create=False)."""
        if not create and not has_key(env):
            raise SecretError("암호화 키가 없습니다. 서버와 같은 SWINV_SECRET_KEY 를 주거나 SWINV_SECRET_FILE 로 서버의 키 파일을 가리키세요.")
        return cls(env.get("SWINV_SECRET_KEY") or _file_key(key_file(env)), listed(env.get("SWINV_SECRET_KEY_PREVIOUS")))

    def encrypt(self, plaintext: str) -> str:
        if plaintext.startswith(PREFIX):  # 멱등
            return plaintext
        return self.encrypt_literal(plaintext)

    def encrypt_literal(self, plaintext: str) -> str:
        """입력 문자열을 항상 암호화한다. `enc:v1:` 로 시작하는 사용자 비밀도 그대로 저장·복호화한다."""
        return PREFIX + self._current.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, value: str) -> str:
        if not value.startswith(PREFIX):
            return value
        for fernet in (self._current, *self._previous):
            plaintext = _opened(fernet, value)
            if plaintext is not None:
                return plaintext
        raise SecretError("저장된 값을 복호화하지 못했습니다. 암호화 키가 바뀌었거나 값이 손상됐습니다.")

    def renewed(self, value: str) -> str:
        """이전 키로 암호화한 값이면 지금 키로 다시 암호화한 것, 아니면 받은 그대로."""
        if not value.startswith(PREFIX) or _opened(self._current, value) is not None:
            return value
        return self.encrypt_literal(self.decrypt(value))

    def derive_keys(self, purpose: bytes) -> tuple[bytes, ...]:
        """용도를 나눠 파생한 키. 첫 번째가 지금 키에서, 나머지가 이전 키에서 나온 것이다. 원본 키는 노출하지 않는다."""
        return tuple(hmac.new(key, purpose, hashlib.sha256).digest() for key in self._keys)

    def derive_key(self, purpose: bytes) -> bytes:
        return self.derive_keys(purpose)[0]

    def derive_box(self, purpose: bytes) -> "SecretBox":
        """그 용도에만 쓰는 암호 상자. 이전 키로 암호화한 값도 읽는다."""
        current, *previous = map(base64.urlsafe_b64encode, self.derive_keys(purpose))
        return SecretBox(current, previous)


def _opened(fernet: Fernet, value: str) -> str | None:
    try:
        return fernet.decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def _file_key(path: Path) -> bytes:
    try:
        if not path.exists():
            _create_key_file(path)
        key = path.read_bytes().strip()
    except OSError as exc:
        raise SecretError(f"키 파일 {path} 을 만들거나 읽을 수 없습니다({exc.strerror}). 폴더의 권한을 확인하거나 SWINV_SECRET_KEY 를 설정하세요.") from None
    try:
        Fernet(key)
    except ValueError:
        raise SecretError(f"키 파일 {path} 의 내용이 Fernet 키가 아닙니다. 백업해 둔 키 파일로 되돌리세요. "
                          "백업이 없어도 이 파일을 지우지 마세요. DB 의 암호화한 자료는 이 키로만 읽을 수 있습니다. "
                          "처음 설치해서 DB 가 비어 있을 때만 지우고 다시 시작하세요. 새 키를 만듭니다.") from None
    return key


def _create_key_file(path: Path) -> None:
    """다 쓴 파일에 이름을 붙인다. 빈 파일부터 만들면 그 사이에 뜬 다른 서버가 빈 키를 읽는다."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, unnamed = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(Fernet.generate_key())
            f.flush()
            os.fsync(f.fileno())
        os.link(unnamed, path)
    except FileExistsError:
        pass  # 먼저 이름을 붙인 서버의 키를 쓴다
    finally:
        os.unlink(unnamed)
