"""서버 환경변수의 단일 정의.

기동할 때 전부 읽어 검사하고, 쓸 수 없는 값이 하나라도 있으면 문제를 모두 모아 알린 뒤 기동하지 않는다.
보안 설정의 오타가 '꺼짐'으로 조용히 처리되면 운영자는 켜진 줄 안다. 오류 문구에는 이름과 규칙만 싣는다(값은 비밀일 수 있다).
"""
from __future__ import annotations

import difflib
import ipaddress
import math
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, fields
from typing import Any, Generic, Iterable, Mapping, Sequence, TypeVar

from fastapi import HTTPException

from swinventory.server.accounts import MFA_REQUIRED_FOR, MIN_SIGNING_KEY_BYTES, check_password, username_key
from swinventory.server.auth import ApiSettings
from swinventory.server.retention import MAX_DAYS, Retention
from swinventory.server.secrets import KEY_HINT, SecretBox, SecretError, listed

T = TypeVar("T")
MIN_TOKEN_LENGTH = 16


class ConfigError(ValueError):
    def __init__(self, problems: Sequence[str]):
        self.problems = tuple(problems)
        super().__init__("서버 설정(환경변수)을 확인하세요.\n" + "\n".join(f"- {p}" for p in self.problems))


class Setting(ABC, Generic[T]):
    """환경변수 하나의 이름·기본값·해석 규칙. parse 는 쓸 수 없는 값에 ValueError 를 던진다."""

    secret = False

    def __init__(self, name: str, default: T):
        self.name = name
        self.default = default

    def read(self, env: Mapping[str, str]) -> T:
        raw = env.get(self.name) or ""
        if not raw.strip():
            return self.default
        if raw.lstrip().startswith("#"):
            raise ValueError("'#' 으로 시작합니다. .env 의 설명은 값 옆이 아니라 별도 줄에 적으세요")
        return self.parse(raw if self.secret else raw.strip())

    @abstractmethod
    def parse(self, raw: str) -> T: ...


class Text(Setting[Any]):
    def parse(self, raw: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise ValueError("제어문자를 넣을 수 없습니다")
        return raw


class Secret(Text):
    """로그·repr 에 나오면 안 되는 값. 앞뒤 공백도 값의 일부다."""

    secret = True


class Flag(Setting[bool]):
    _WORDS = {"1": True, "true": True, "yes": True, "on": True, "0": False, "false": False, "no": False, "off": False}

    def parse(self, raw: str) -> bool:
        try:
            return self._WORDS[raw.lower()]
        except KeyError:
            raise ValueError("true 또는 false 로 적으세요") from None


class Choice(Setting[str]):
    """정해진 낱말 가운데 하나. 첫 번째가 기본값이다."""

    def __init__(self, name: str, words: Iterable[str]):
        self._words = tuple(words)
        super().__init__(name, self._words[0])

    def parse(self, raw: str) -> str:
        if raw.lower() not in self._words:
            raise ValueError(f"{', '.join(self._words)} 가운데 하나로 적으세요")
        return raw.lower()


class Number(Setting[Any]):
    """기본값이 실수면 실수, 아니면 정수를 받는다."""

    def __init__(self, name: str, default: float | None, *, low: float, high: float):
        super().__init__(name, default)
        self._low, self._high = low, high

    def parse(self, raw: str) -> float:
        kind = float if isinstance(self.default, float) else int
        try:
            value = kind(raw)
        except ValueError:
            raise ValueError("숫자로 적으세요" + ("" if kind is float else "(정수, 단위 없이)")) from None
        if not (math.isfinite(value) and self._low <= value <= self._high):
            raise ValueError(f"{self._low}~{self._high} 범위로 적으세요")
        return value


class Days(Number):
    """보존 일수. 비우면 지우지 않는다."""

    def __init__(self, name: str, *, low: int = 1):
        super().__init__(name, None, low=low, high=MAX_DAYS)

    def parse(self, raw: str) -> float:
        try:
            return super().parse(raw)
        except ValueError as exc:
            raise ValueError(f"{exc}. 지우지 않으려면 비워 두세요") from None


class Listed(Setting[tuple[str, ...]]):
    """쉼표로 구분한 목록. 항목 규칙은 하위 클래스가 정한다."""

    def __init__(self, name: str):
        super().__init__(name, ())

    def parse(self, raw: str) -> tuple[str, ...]:
        return tuple(map(self.item, listed(raw)))

    @abstractmethod
    def item(self, value: str) -> str: ...


class Tokens(Listed):
    secret = True

    def item(self, value: str) -> str:
        if len(value) < MIN_TOKEN_LENGTH or not re.fullmatch(r"[!-~]+", value):
            raise ValueError(f"토큰은 공백 없는 영문·숫자·기호 {MIN_TOKEN_LENGTH}자 이상이어야 합니다(예: openssl rand -hex 32)")
        return value


class Networks(Listed):
    def item(self, value: str) -> str:
        try:
            network = ipaddress.ip_network(value)
        except ValueError:
            raise ValueError("IP 주소나 CIDR 대역으로 적으세요(예: 10.0.0.1, 172.16.0.0/12)") from None
        if network.prefixlen == 0:
            raise ValueError("모든 주소를 믿으면 누구나 자기 접속 주소를 지어낼 수 있습니다. 프록시의 주소만 적으세요")
        if getattr(network.network_address, "ipv4_mapped", None):  # 접속 주소는 IPv4 로 바꿔 견주므로 절대 맞지 않는다
            raise ValueError("IPv4 주소는 앞의 ::ffff: 를 떼고 적으세요(예: 10.0.0.1)")
        return value


class Hosts(Listed):
    def item(self, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:]+", value):
            raise ValueError("주소 전체가 아니라 호스트 이름만 적으세요(예: llm.corp.example)")
        return value


class Patterns(Listed):
    def item(self, value: str) -> str:
        if len(value) > 200:
            raise ValueError("이름 패턴은 200자 이하로 적으세요")
        return value


class FernetKeys(Listed):
    secret = True

    def item(self, value: str) -> str:
        try:
            SecretBox(value)
        except SecretError:
            raise ValueError(f"Fernet 키 형식이 아닙니다. 새 키 생성: {KEY_HINT}") from None
        return value


class SigningKeys(Listed):
    secret = True

    def item(self, value: str) -> str:
        if len(value.encode()) < MIN_SIGNING_KEY_BYTES:
            raise ValueError(f"{MIN_SIGNING_KEY_BYTES}바이트 이상이어야 합니다")
        return value


class One(Setting[Any]):
    """목록 규칙을 값 하나에 적용한다."""

    def __init__(self, listed: Listed):
        super().__init__(listed.name, None)
        self._listed, self.secret = listed, listed.secret

    def parse(self, raw: str) -> str:
        return self._listed.item(raw.strip())


class DatabaseUrl(Text):
    secret = True  # 비밀번호가 들어 있을 수 있다

    def parse(self, raw: str) -> str:
        from sqlalchemy.engine import make_url
        from sqlalchemy.exc import ArgumentError

        raw = raw.strip()
        # 첫 @ 에서 비밀번호가 끝난 것으로 읽는다. 뒤에 또 있으면 비밀번호의 뒷부분이 호스트 이름이 되고, 접속 오류가 그 이름을 로그에 적는다
        if re.match(r"[^/]+://[^:/]*:[^@]*@.*@", raw):
            raise ValueError("비밀번호에 @ 가 있으면 비밀번호만 SWINV_DB_PASSWORD 에 따로 적으세요")
        try:
            make_url(raw)
        except (ArgumentError, ValueError):  # 포트가 숫자가 아니면 ValueError 이고, 그 문구에 값이 들어 있다
            raise ValueError("SQLAlchemy 주소 형식이 아닙니다(예: postgresql+psycopg://swinv@db:5432/swinv)") from None
        return raw


class PublicUrl(Text):
    def parse(self, raw: str) -> str:
        from swinventory.server.api.enroll import validate_base_url

        return _by_rule(validate_base_url, raw)


class Username(Text):
    def parse(self, raw: str) -> str:
        return _by_rule(username_key, raw)


class Password(Secret):
    def parse(self, raw: str) -> str:
        _by_rule(check_password, raw)
        return raw


def _by_rule(rule, value: str):  # noqa: ANN001, ANN202
    """API 입력과 같은 규칙을 쓴다. 규칙 함수의 HTTP 오류를 설정 오류로 바꾼다."""
    try:
        return rule(value)
    except HTTPException as exc:
        raise ValueError(str(exc.detail)) from None


def _env(setting: Setting) -> Any:
    return field(default=setting.default, repr=not setting.secret, metadata={"setting": setting})


@dataclass(frozen=True)
class ServerConfig:
    db_url: str = _env(DatabaseUrl("SWINV_DB_URL", "sqlite:///swinventory.db"))
    db_password: str | None = _env(Secret("SWINV_DB_PASSWORD", None))
    statement_timeout_ms: int = _env(Number("SWINV_DB_STATEMENT_TIMEOUT_MS", 30_000, low=0, high=3_600_000))
    ingest_tokens: tuple[str, ...] = _env(Tokens("SWINV_INGEST_TOKENS"))
    read_tokens: tuple[str, ...] = _env(Tokens("SWINV_READ_TOKENS"))
    admin_tokens: tuple[str, ...] = _env(Tokens("SWINV_ADMIN_TOKENS"))
    require_scoped_ingest: bool = _env(Flag("SWINV_REQUIRE_SCOPED_INGEST", True))
    stale_after_hours: float = _env(Number("SWINV_STALE_AFTER_HOURS", 48.0, low=0.1, high=8760.0))
    max_body_bytes: int = _env(Number("SWINV_MAX_BODY_BYTES", 32 * 1024 * 1024, low=1024, high=1024 ** 3))
    ai_endpoint_allowlist: tuple[str, ...] = _env(Hosts("SWINV_AI_ENDPOINT_ALLOWLIST"))
    openai_api_key: str | None = _env(Secret("OPENAI_API_KEY", None))
    public_url: str | None = _env(PublicUrl("SWINV_PUBLIC_URL", None))
    trusted_proxies: tuple[str, ...] = _env(Networks("SWINV_TRUSTED_PROXIES"))
    secret_key: str | None = _env(One(FernetKeys("SWINV_SECRET_KEY")))
    secret_keys_previous: tuple[str, ...] = _env(FernetKeys("SWINV_SECRET_KEY_PREVIOUS"))
    secret_file: str | None = _env(Text("SWINV_SECRET_FILE", None))
    jwt_secret: str | None = _env(One(SigningKeys("SWINV_JWT_SECRET")))
    jwt_secrets_previous: tuple[str, ...] = _env(SigningKeys("SWINV_JWT_SECRET_PREVIOUS"))
    admin_username: str | None = _env(Username("SWINV_ADMIN_USERNAME", None))
    admin_password: str | None = _env(Password("SWINV_ADMIN_PASSWORD", None))
    require_mfa: str = _env(Choice("SWINV_REQUIRE_MFA", MFA_REQUIRED_FOR))
    nvd_api_key: str | None = _env(Secret("SWINV_NVD_API_KEY", None))
    osv_enabled: bool = _env(Flag("SWINV_OSV_ENABLED", True))
    osv_exclude: tuple[str, ...] = _env(Patterns("SWINV_OSV_EXCLUDE"))
    feed_sync_hours: int | None = _env(Number("SWINV_FEED_SYNC_HOURS", None, low=0, high=720))
    prune_snapshot_days: int | None = _env(Days("SWINV_PRUNE_SNAPSHOT_DAYS", low=2))
    prune_event_days: int | None = _env(Days("SWINV_PRUNE_EVENT_DAYS"))
    prune_host_days: int | None = _env(Days("SWINV_PRUNE_HOST_DAYS"))
    prune_token_days: int | None = _env(Days("SWINV_PRUNE_TOKEN_DAYS"))
    allow_self_approval: bool = _env(Flag("SWINV_ALLOW_SELF_APPROVAL", True))
    api_docs_enabled: bool = _env(Flag("SWINV_API_DOCS_ENABLED", False))
    agent_dir: str | None = _env(Text("SWINV_AGENT_DIR", None))
    host: str = _env(Text("SWINV_HOST", "127.0.0.1"))
    port: int = _env(Number("SWINV_PORT", 8000, low=1, high=65_535))

    @classmethod
    def settings(cls) -> tuple[Setting, ...]:
        return tuple(f.metadata["setting"] for f in fields(cls))

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "ServerConfig":
        values: dict[str, Any] = {}
        problems: list[str] = []
        for f in fields(cls):
            setting = f.metadata["setting"]
            try:
                values[f.name] = setting.read(env)
            except ValueError as exc:
                problems.append(f"{setting.name}: {exc}")
        if not problems and bool(values["admin_username"]) != bool(values["admin_password"]):
            problems.append("SWINV_ADMIN_USERNAME 과 SWINV_ADMIN_PASSWORD 는 함께 설정하세요")
        problems += cls._misspelled(env)
        if problems:
            raise ConfigError(problems)
        return cls(**values)

    @classmethod
    def _misspelled(cls, env: Mapping[str, str]) -> list[str]:
        """이름의 오타는 값의 오타와 결과가 같다(설정이 적용되지 않는다). 비슷하지 않은 이름은 에이전트·Compose 용일 수 있어 두고 본다."""
        known = {s.name for s in cls.settings()}
        found = []
        for name in sorted(n for n in env if n.startswith("SWINV_") and n not in known):
            close = difflib.get_close_matches(name, known, n=1, cutoff=0.88)
            if close:
                found.append(f"{name}: 없는 이름입니다. {close[0]} 의 오타인지 확인하세요")
        return found

    def database_url(self) -> str:
        """비밀번호를 따로 받으면 @·%·: 같은 문자를 주소 규칙에 맞게 바꿔 적지 않아도 된다."""
        if self.db_password is None:
            return self.db_url
        from sqlalchemy.engine import make_url

        return make_url(self.db_url).set(password=self.db_password).render_as_string(hide_password=False)

    def retention(self) -> Retention:
        return Retention(self.prune_snapshot_days, self.prune_event_days, self.prune_host_days, self.prune_token_days)

    def api_settings(self) -> ApiSettings:
        shared = {f.name for f in fields(ApiSettings)} & {f.name for f in fields(self)}
        return ApiSettings(**{name: getattr(self, name) for name in shared})
