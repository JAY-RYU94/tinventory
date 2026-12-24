"""AI 연결 주소. 호출할 때 쓰는 httpx 로 읽고 정리한 주소만 저장하고 부른다. 해석기가 다르면 검사한 곳과 부르는 곳이 어긋난다."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import NamedTuple

import httpx

_EXAMPLE = "예: https://llm.corp.example/v1"
_MAX_LENGTH = 500
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
# 호출할 때 주소 뒤에 /chat/completions 를 붙인다. 문서에서 전체 경로를 복사해 넣으면 두 번 붙는다.
_API_PATHS = ("/chat/completions", "/completions", "/responses", "/embeddings", "/models")


class AiConfigError(ValueError):
    """AI 설정이 규칙에 맞지 않는다. 문구는 화면에 그대로 보이므로, 비밀값이 섞였을 수 있는 입력을 옮겨 적지 않는다."""


class Origin(NamedTuple):
    """비밀값을 보내도 되는 범위. 경로가 달라도 이 셋이 같으면 같은 서버다."""

    scheme: str
    host: str
    port: int

    @classmethod
    def of(cls, url: str) -> Origin | None:
        """주소가 가리키는 서버. 알 수 없으면 None."""
        try:
            parsed = httpx.Request("POST", url).url  # 부를 수 없는 이름(잘못된 xn--…)은 요청을 만들어 보아야 드러난다
        except (httpx.InvalidURL, UnicodeError):
            return None
        host = canonical_host(parsed.raw_host.decode("ascii"))
        if parsed.scheme not in _DEFAULT_PORTS or host is None:
            return None
        port = _DEFAULT_PORTS[parsed.scheme] if parsed.port is None else parsed.port
        return cls(parsed.scheme, host, port) if 1 <= port <= 65535 else None

    @property
    def official(self) -> bool:
        return self.host == "api.openai.com"


@dataclass(frozen=True)
class Endpoint:
    origin: Origin
    path: str

    @classmethod
    def parse(cls, text: str) -> Endpoint:
        if any(ch.isspace() or not ch.isprintable() for ch in text):
            raise AiConfigError(f"엔드포인트 중간에 공백이나 보이지 않는 글자가 있습니다. 지우고 다시 입력하세요. {_EXAMPLE}")
        if "?" in text or "#" in text:
            raise AiConfigError(f"엔드포인트에는 ? 나 # 뒤의 값을 넣을 수 없습니다. 인증 정보는 API 키나 추가 HTTP 헤더에 입력하세요. {_EXAMPLE}")
        origin = Origin.of(text)
        if origin is None:
            raise AiConfigError(f"엔드포인트는 http:// 나 https:// 로 시작하고 호스트와 포트(1~65535)가 올바른 주소여야 합니다. {_EXAMPLE}")
        url = httpx.URL(text)
        if url.userinfo:
            raise AiConfigError(f"엔드포인트에 사용자 이름이나 비밀번호를 넣을 수 없습니다. API 키나 추가 HTTP 헤더에 입력하세요. {_EXAMPLE}")
        path = url.raw_path.decode("ascii").rstrip("/")
        endpoint = cls(origin, path)
        if len(str(endpoint)) > _MAX_LENGTH:
            raise AiConfigError(f"엔드포인트가 너무 깁니다. 한글 등을 %ED%95%9C 처럼 바꾼 길이가 {_MAX_LENGTH}자를 넘지 않아야 합니다. {_EXAMPLE}")
        for api_path in _API_PATHS:
            if path.lower().endswith(api_path):
                raise AiConfigError(f"엔드포인트는 {api_path} 앞까지만 입력하세요. 예: {cls(origin, path[:-len(api_path)])}")
        return endpoint

    def __str__(self) -> str:
        scheme, host, port = self.origin
        authority = f"[{host}]" if ":" in host else host
        if port != _DEFAULT_PORTS[scheme]:
            authority += f":{port}"
        return f"{scheme}://{authority}{self.path}"


def canonical_host(value: str) -> str | None:
    """ASCII 호스트 이름이나 IP 를 비교할 수 있는 한 가지 모양으로 바꾼다. 호스트가 아니면 None."""
    host = value.lower().rstrip(".").removeprefix("[").removesuffix("]")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    labels = host.split(".")
    # 숫자로 끝나는 이름은 운영체제가 IP 로 읽는다(2852039166 = 169.254.169.254).
    valid = all(_LABEL.fullmatch(label) for label in labels) and not _NUMBER.fullmatch(labels[-1])
    return host if valid else None
