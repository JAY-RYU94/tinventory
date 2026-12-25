"""AI 연결 설정(tclient 의 사내 엔드포인트 규약): 쓰기 전용 암호화 키, 신뢰 영역, 제한된 TLS 검증 해제, 엔드포인트 정책."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Annotated, Callable, Iterable, Literal, Mapping

from pydantic import BaseModel, Field, StringConstraints, ValidationError, field_validator, model_validator

from swinventory.server.ai.endpoint import AiConfigError, Endpoint, Origin, canonical_host
from swinventory.server.ai.llm import AiConfig
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.secrets import SecretBox, SecretError
from swinventory.server.setting_store import Changed, SettingStore, SettingUpdate

BLOCKED_HOSTS = {"metadata.google.internal"}        # 클라우드 메타데이터는 어떤 설정으로도 호출하지 않는다
_API_KEY = re.compile(r"[!-~]*")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_RESERVED_HEADERS = {
    "accept", "connection", "content-length", "content-type", "expect", "host", "keep-alive",
    "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade",
}
_MAX_HEADER_TOTAL = 16_384
Trimmed = Annotated[str, StringConstraints(strip_whitespace=True)]


class AiNotConfigured(RuntimeError):
    """AI 를 부를 수 있는 설정이 없다. 메시지는 UI 에 그대로 보인다."""


class AiHeaderIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    # null means keep the saved secret for this name; "" is a real empty header value.
    value: str | None = Field(default=None, max_length=4096)

    @field_validator("name")
    @classmethod
    def _header_name(cls, value: str) -> str:
        if not _HEADER_NAME.fullmatch(value):
            raise ValueError("헤더 이름에는 HTTP token 문자만 쓸 수 있습니다")
        if value.casefold() in _RESERVED_HEADERS:
            raise ValueError("HTTP 요청 제어에 쓰이는 헤더는 추가할 수 없습니다")
        return value

    @field_validator("value")
    @classmethod
    def _header_value(cls, value: str | None) -> str | None:
        if value is None:
            return None
        # HTAB is valid HTTP field whitespace. Reject all other C0 controls, DEL, CR/LF and NUL.
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7f for ch in value):
            raise ValueError("헤더 값에 제어문자를 넣을 수 없습니다")
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            raise ValueError("헤더 값에는 Latin-1 문자만 쓸 수 있습니다") from None
        return value


class AiConnection(BaseModel):
    """비밀이 아닌 값. 화면에 그대로 보여 준다."""

    base_url: Trimmed = Field(description="/chat/completions 앞까지의 주소. 예: https://llm.corp.example/v1")
    model: Trimmed = Field(min_length=1, max_length=128)
    trust_zone: Literal["internal", "external"]
    verify_ssl: bool | None = None
    ca_file: Trimmed | None = Field(default=None, max_length=500)
    timeout: float = Field(default=120.0, gt=0, le=600, description="답을 다 받을 때까지의 시간(초)")
    max_tokens: int = Field(default=4000, ge=256, le=128_000)

    @field_validator("model", "ca_file")
    @classmethod
    def _no_control_chars(cls, value: str | None) -> str | None:
        if value is not None and re.search(r"[\x00-\x1f\x7f]", value):
            raise ValueError("제어문자를 넣을 수 없습니다")
        return value


class AiSettingsIn(SettingUpdate, AiConnection):
    api_key: Trimmed | None = Field(default=None, max_length=500, description="쓰기 전용. 비우면 기존 값 유지. base_url 의 scheme·호스트·포트가 바뀌면 다시 입력해야 한다")
    clear_api_key: bool = False
    extra_headers: list[AiHeaderIn] | None = Field(default=None, max_length=32)
    auth_header: str | None = Field(default=None, max_length=128)

    @field_validator("auth_header")
    @classmethod
    def _auth_header_name(cls, value: str | None) -> str | None:
        if value is not None and not _HEADER_NAME.fullmatch(value):
            raise ValueError("사용자 인증 헤더는 올바른 HTTP 헤더 이름이어야 합니다")
        return value

    @model_validator(mode="after")
    def _unique_bounded_headers(self) -> "AiSettingsIn":
        if self.extra_headers is None:
            return self
        seen: set[str] = set()
        total = 0
        for item in self.extra_headers:
            key = item.name.casefold()
            if key in seen:
                raise ValueError("헤더 이름은 대소문자를 구분하지 않고 중복될 수 없습니다")
            seen.add(key)
            total += len(item.name) + (len(item.value) if item.value is not None else 0)
        if total > _MAX_HEADER_TOTAL:
            raise ValueError("추가 헤더 전체 크기는 16 KiB 이하여야 합니다")
        return self


class _SavedHeader(BaseModel):
    name: str
    value_enc: str


class _Saved(AiConnection):
    """DB 에 저장하는 문서. 비밀값은 암호문이다."""

    api_key_enc: str | None = None
    extra_headers: list[_SavedHeader] = []
    auth_header: str | None = None


def allowed_endpoint(s: AiConnection, allowlist: tuple[str, ...]) -> Endpoint:
    """호출해도 되는 주소. 저장할 때와 부르기 직전에 모두 거친다."""
    endpoint = Endpoint.parse(s.base_url)
    scheme, host, _ = endpoint.origin
    try:
        link_local = ipaddress.ip_address(host).is_link_local
    except ValueError:  # IP 가 아니라 호스트 이름
        link_local = False
    if link_local or host in BLOCKED_HOSTS:
        raise AiConfigError("클라우드 메타데이터 주소(169.254.x.x, metadata.google.internal)는 사용할 수 없습니다. AI 서버의 주소를 입력하세요.")
    # 이 호스트는 저장된 API 키와 비밀 헤더를 받는다. 배포하는 사람이 허용한 곳만 고를 수 있고, 목록이 비면 공식 API 만 남는다.
    if not endpoint.origin.official and host not in {canonical_host(item) for item in allowlist}:
        raise AiConfigError(f"허용된 AI 서버가 아닙니다: {host}. 서버의 환경변수 SWINV_AI_ENDPOINT_ALLOWLIST 에 추가하고 다시 시작하세요.")
    if endpoint.origin.official and s.trust_zone != "external":
        raise AiConfigError("공식 OpenAI API 는 외부 서비스입니다. 신뢰 영역을 external 로 바꾸세요.")
    if s.trust_zone == "external" and scheme != "https":
        raise AiConfigError("신뢰 영역이 external 이면 https 주소만 사용할 수 있습니다.")
    if s.verify_ssl is False and s.trust_zone != "internal":
        raise AiConfigError("TLS 검증은 신뢰 영역이 internal 일 때만 끌 수 있습니다. 사내에서 발급한 인증서라면 사설 CA 파일을 지정하세요.")
    return endpoint


def _checked_key(value: str) -> str:
    if not _API_KEY.fullmatch(value):
        raise AiConfigError("API 키에 공백이나 한글처럼 보낼 수 없는 글자가 있습니다. 설정이나 환경변수 OPENAI_API_KEY 에 발급받은 값을 그대로 입력하세요.")
    return value


def _reject_two_credentials(key: str | None, headers: Iterable[str]) -> None:
    if key and "authorization" in {name.casefold() for name in headers}:
        raise AiConfigError("추가 Authorization 헤더는 API 키와 함께 쓸 수 없습니다. 저장된 API 키나 서버의 환경변수 OPENAI_API_KEY 를 지우거나 다른 헤더 이름을 사용하세요.")


class AiConfigStore(SettingStore[_Saved | None]):
    key, title = "ai_config", "AI 연결"

    def __init__(self, repo: InventoryRepository, box: Callable[[], SecretBox], env: Mapping[str, str],
                 allowlist: tuple[str, ...] = (), clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        super().__init__(repo, clock)
        self._box, self._env, self._allowlist = box, env, allowlist

    def _parse(self, raw: str | None) -> _Saved | None:
        """손상된 설정은 없는 것으로 본다. 화면에서 다시 저장하면 된다."""
        try:
            return _Saved.model_validate_json(raw) if raw else None
        except ValidationError:
            return None

    def _dump(self, value: _Saved) -> str:
        return value.model_dump_json()

    def _env_key(self, origin: Origin | None) -> str:
        """OPENAI_API_KEY 는 OpenAI 의 키다. 다른 서버로는 보내지 않는다."""
        return self._env.get("OPENAI_API_KEY", "").strip() if origin and origin.official else ""

    def public(self, saved: _Saved | None) -> dict:
        """API 응답용. 키 자체는 절대 싣지 않고 존재 여부와 출처만 알려준다."""
        if saved is None:
            return {"configured": False, "has_api_key": False, "api_key_source": None, "extra_headers": [], "auth_header": None}
        source = "settings" if saved.api_key_enc else "env" if self._env_key(Origin.of(saved.base_url)) else None
        return {"configured": True, "has_api_key": source is not None, "api_key_source": source,
                **saved.model_dump(include=set(AiConnection.model_fields)),
                "extra_headers": [{"name": h.name, "has_value": True} for h in saved.extra_headers], "auth_header": saved.auth_header}

    def update(self, s: AiSettingsIn) -> Changed[_Saved | None]:
        return self.change(lambda saved: self._merged(s, saved), s.expected_revision)

    def _merged(self, s: AiSettingsIn, saved: _Saved | None) -> _Saved:
        """새로 받은 값에, 받지 않은 비밀값은 저장된 것을 붙인다."""
        endpoint = allowed_endpoint(s, self._allowlist)
        kept = []  # 새로 받지 않아 저장된 값을 그대로 쓰는 비밀값의 이름
        enc = None
        if s.api_key:
            # SecretBox.encrypt 는 enc:v1: 접두사를 기존 암호문으로 보므로 사용자 입력은 항상 새로 암호화한다.
            enc = self._box().encrypt_literal(_checked_key(s.api_key))
        elif saved and saved.api_key_enc and not s.clear_api_key:
            enc = saved.api_key_enc
            kept.append("API 키")

        old = {h.name.casefold(): h for h in saved.extra_headers} if saved else {}
        wanted = [AiHeaderIn(name=h.name) for h in old.values()] if s.extra_headers is None else s.extra_headers
        headers = []
        for item in wanted:
            if item.value is None and item.name.casefold() in old:
                value_enc = old[item.name.casefold()].value_enc
                kept.append(item.name)
            else:
                value_enc = self._box().encrypt_literal(item.value or "")
            headers.append(_SavedHeader(name=item.name, value_enc=value_enc))
        if kept and Origin.of(saved.base_url) != endpoint.origin:
            raise AiConfigError(f"새 엔드포인트로 바꿀 때는 저장된 비밀값을 그대로 쓸 수 없습니다. 새 값을 입력하거나 삭제하세요: {', '.join(kept)}")
        try:
            total = sum(len(h.name) + len(self._box().decrypt(h.value_enc)) for h in headers)
        except SecretError:
            raise AiConfigError("저장된 추가 HTTP 헤더를 읽지 못했습니다. 헤더 값을 다시 입력하세요.") from None
        if total > _MAX_HEADER_TOTAL:
            raise AiConfigError("추가 HTTP 헤더의 이름과 값은 모두 합해 16 KiB 이하여야 합니다. 값을 줄이거나 필요 없는 헤더를 삭제하세요.")

        names = {h.name.casefold(): h.name for h in headers}
        auth_header = s.auth_header if saved is None or "auth_header" in s.model_fields_set else saved.auth_header
        if auth_header is not None:
            if auth_header.casefold() not in names:
                raise AiConfigError("사용자 인증 헤더로 고른 이름이 추가 HTTP 헤더에 없습니다. 헤더를 추가하거나 다른 이름을 고르세요.")
            auth_header = names[auth_header.casefold()]
        _reject_two_credentials(enc or self._env_key(endpoint.origin), names)

        return _Saved(**{**s.model_dump(include=set(AiConnection.model_fields)), "base_url": str(endpoint), "ca_file": s.ca_file or None},
                      api_key_enc=enc, extra_headers=headers, auth_header=auth_header)

    def resolve(self) -> AiConfig:
        """실행용 설정(복호화된 키 포함). 쓸 수 있는 설정이 없으면 AiNotConfigured."""
        saved = self.load()
        if saved is None:
            raise AiNotConfigured("AI 연결이 설정되지 않았습니다. 설정 화면에서 엔드포인트와 모델을 입력하세요.")
        # 저장된 값도 다시 검사한다. 저장한 뒤에 허용 목록이나 환경변수가 바뀌었을 수 있다.
        try:
            endpoint = allowed_endpoint(saved, self._allowlist)
            key = _checked_key(self._box().decrypt(saved.api_key_enc) if saved.api_key_enc else self._env_key(endpoint.origin))
            # HTTP 는 값 앞뒤의 공백을 값으로 보지 않는다.
            headers = {h.name: self._box().decrypt(h.value_enc).strip(" \t") for h in saved.extra_headers}
            _reject_two_credentials(key, headers)
        except AiConfigError as exc:
            raise AiNotConfigured(f"저장된 AI 설정을 쓸 수 없습니다. {exc}") from None
        except SecretError:
            raise AiNotConfigured("저장된 AI 설정을 쓸 수 없습니다. 암호화 키가 바뀌어 API 키나 추가 HTTP 헤더를 읽지 못했습니다. 설정에서 다시 입력하세요.") from None
        if saved.trust_zone == "external" and not key and not headers.get(saved.auth_header):
            raise AiNotConfigured("외부 AI 서비스에는 API 키나 사용자 인증 헤더가 필요합니다. 설정에서 입력하세요. 환경변수 OPENAI_API_KEY 는 api.openai.com 에만 보냅니다.")
        return AiConfig(base_url=str(endpoint), model=saved.model, trust_zone=saved.trust_zone, api_key=key, verify_ssl=saved.verify_ssl,
                        ca_file=saved.ca_file, timeout=saved.timeout, max_tokens=saved.max_tokens, extra_headers=tuple(headers.items()))
