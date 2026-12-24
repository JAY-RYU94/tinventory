"""OpenAI 호환 chat completions 클라이언트. 답이 끝까지 왔는지 확인하고, 실패는 화면에 보일 수 있는 문구로 바꾼다."""
from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable

from swinventory.server.ai.http import AiHttp, AiHttpError

log = logging.getLogger("swinventory.ai")

# DB 나 JSON 응답에 담을 수 없거나(NUL, 짝 없는 대체 문자) 화면에 보이지 않는 글자. 탭과 줄바꿈은 남긴다.
_UNSTORABLE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")
_SECRET_PIECE = 8  # 비밀값과 이만큼 이어서 같으면 일부가 되돌아온 것으로 본다


class LlmError(RuntimeError):
    """메시지는 UI 에 그대로 보여줘도 안전하다(키·원문 응답을 싣지 않는다)."""


@dataclass(frozen=True)
class AiConfig:
    base_url: str
    model: str
    trust_zone: str  # internal | external
    api_key: str = ""
    verify_ssl: bool | None = None  # None=기본(검증). False 는 internal 에서만 허용(검증은 설정 저장 시점)
    ca_file: str | None = None      # 사내 게이트웨이의 사설 CA — 검증을 끄는 것보다 낫다
    timeout: float = 120.0          # 답을 다 받을 때까지의 시간(초)
    max_tokens: int = 4000
    extra_headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class LlmResult:
    text: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    finish_known: bool = True  # False 면 AI 서버가 finish_reason 을 주지 않아 답이 끝까지 왔는지 모른다


class LlmClient(ABC):
    @abstractmethod
    def complete(self, system: str, user: str) -> LlmResult:
        """잘리거나 막힌 답은 돌려주지 않고 LlmError 를 던진다."""


LlmFactory = Callable[[AiConfig], LlmClient]


def default_llm_factory(config: AiConfig) -> LlmClient:
    try:
        http = AiHttp(verify=config.verify_ssl is not False, ca_file=config.ca_file)
    except OSError:
        raise LlmError("사설 CA 파일을 읽지 못했습니다. 경로와 읽기 권한, PEM 형식인지 확인하세요.") from None
    return OpenAICompatClient(config, http)


class OpenAICompatClient(LlmClient):
    def __init__(self, config: AiConfig, http: AiHttp):
        self._cfg = config
        self._http = http
        self._url = f"{config.base_url}/chat/completions"
        values = [_one_line(value) for value in (config.api_key, *(value for _, value in config.extra_headers))]
        # 서버는 Bearer 같은 인증 방식을 뺀 값만 되돌려 주기도 한다.
        self._secrets = {secret for value in values for secret in (value, value.partition(" ")[2]) if secret}

    def complete(self, system: str, user: str) -> LlmResult:
        deadline = time.monotonic() + self._cfg.timeout
        body: dict = {"model": self._cfg.model, "max_tokens": self._cfg.max_tokens,
                      "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        # temperature 등 샘플링 파라미터는 보내지 않는다(신형 모델이 400 으로 거부).
        status, raw = self._post(body, deadline)
        if status == 400 and b"max_completion_tokens" in raw:  # 신형 OpenAI 모델: max_tokens 대신 이 이름을 요구
            body["max_completion_tokens"] = body.pop("max_tokens")
            status, raw = self._post(body, deadline)
        if not 200 <= status < 300:
            raise LlmError(self._status_message(status, raw))
        return self._read(raw)

    def _post(self, body: dict, deadline: float) -> tuple[int, bytes]:
        try:
            return self._http.post_json(self._url, body, self._headers(), max(deadline - time.monotonic(), 0))
        except TimeoutError:
            raise LlmError(f"AI 서버가 {self._cfg.timeout:g}초 안에 답을 마치지 않았습니다. 설정에서 타임아웃을 늘리거나 AI 서버의 상태를 확인하세요.") from None
        except AiHttpError as exc:
            log.warning("AI 서버 호출 실패: %s %s", exc, self._safe(exc.detail))
            raise LlmError(str(exc)) from None

    def _headers(self) -> dict[str, str]:
        fields = [("Content-Type", "application/json"), ("Accept", "application/json"), *self._cfg.extra_headers]
        if self._cfg.api_key:  # 키가 없는 사내 게이트웨이(로컬 Ollama 등)는 헤더를 보내지 않는다
            fields.append(("Authorization", f"Bearer {self._cfg.api_key}"))
        if len({name.casefold() for name, _ in fields}) < len(fields):
            raise LlmError("같은 이름의 HTTP 헤더를 두 번 보내게 됩니다. 설정에서 하나만 남기세요. 추가 Authorization 헤더는 API 키와 함께 쓸 수 없습니다.")
        return dict(fields)

    def _read(self, raw: bytes) -> LlmResult:
        try:
            data = json.loads(raw)
            choice = data["choices"][0]
            message = choice["message"]
            text, refusal, finish = (_UNSTORABLE.sub("", value or "").strip()
                                     for value in (message.get("content"), message.get("refusal"), choice.get("finish_reason")))
        except (ValueError, LookupError, TypeError, AttributeError, RecursionError):
            raise LlmError(self._with_reason("AI 서버의 답이 OpenAI 호환 형식이 아닙니다", raw, "엔드포인트가 채팅 API(/chat/completions)를 제공하는지 확인하세요.")) from None
        prompt_tokens, completion_tokens = (_token_count(data.get("usage"), name) for name in ("prompt_tokens", "completion_tokens"))
        if refusal:
            raise LlmError(f"AI 모델이 답을 거절했습니다: {self._safe(refusal)} — 다른 모델을 쓰거나 제공자의 사용 정책을 확인하세요.")
        # finish_reason 이 없어도 한도를 다 썼으면 잘린 것이다.
        if finish == "length" or (not finish and (completion_tokens or 0) >= self._cfg.max_tokens):
            raise LlmError(f"AI 의 답이 최대 출력 토큰({self._cfg.max_tokens})에 걸려 중간에 잘렸습니다. 설정에서 최대 출력 토큰을 늘리세요. "
                           "늘려도 같으면 더 긴 문맥을 받는 모델이 필요합니다.")
        if finish == "content_filter":
            raise LlmError("AI 서비스의 안전 필터가 답을 막았습니다. 제공자의 콘텐츠 필터 설정을 확인하거나 다른 모델을 쓰세요.")
        if finish and finish != "stop":
            raise LlmError(f"AI 서버가 답을 마치지 않고 멈췄습니다(finish_reason: {self._safe(finish)}). 다시 시도하고, 계속되면 다른 모델을 쓰세요.")
        if not text:
            raise LlmError("AI 모델이 빈 답을 보냈습니다. 모델 이름을 확인하거나 다른 모델을 쓰세요.")
        return LlmResult(text, str(data.get("model") or self._cfg.model), prompt_tokens, completion_tokens, finish_known=bool(finish))

    def _status_message(self, status: int, raw: bytes) -> str:
        if status < 400:
            return f"AI 서버가 다른 주소로 보내려고 합니다({status}). 인증 정보가 새지 않게 따라가지 않았습니다. 최종 주소를 엔드포인트에 입력하세요."
        if status in (401, 403):
            return f"AI 서버가 인증을 거부했습니다({status}). API 키나 사용자 인증 헤더의 값과 권한을 확인하세요."
        if status == 404:
            return f"AI 서버에 {self._url} 경로나 이 모델이 없습니다(404). 엔드포인트(보통 /v1 로 끝납니다)와 모델 이름을 확인하세요."
        if status == 429:
            return "AI 서버의 사용 한도를 넘었습니다(429). 잠시 뒤 다시 시도하고, 계속되면 제공자의 사용량과 결제 상태를 확인하세요."
        if status >= 500:
            return f"AI 서버에서 오류가 났습니다({status}). 잠시 뒤 다시 시도하고, 계속되면 AI 서버의 로그를 확인하세요."
        return self._with_reason(f"AI 서버가 요청을 거부했습니다({status})", raw, "엔드포인트와 모델 이름, 최대 출력 토큰을 확인하세요.")

    def _with_reason(self, what: str, raw: bytes, hint: str) -> str:
        """본문에 AI 서버의 설명이 있으면 그것을, 없으면 확인할 것을 붙인다."""
        reason = self._safe(_provider_message(raw))
        return f"{what}: {reason}" if reason else f"{what}. {hint}"

    def _safe(self, text: str) -> str:
        """AI 서버나 통신 오류에서 온 문구를 화면과 로그에 쓸 수 있게 다듬는다. 오류 본문은 클 수 있어 앞부분만 본다."""
        text = _one_line(text[:2000])
        hidden: set[int] = set()
        for secret in self._secrets:
            size = min(len(secret), _SECRET_PIECE)
            pieces = {secret[i:i + size] for i in range(len(secret) - size + 1)}
            for i in range(len(text) - size + 1):
                if text[i:i + size] in pieces:
                    hidden.update(range(i, i + size))
        return re.sub("\0+", "***", "".join("\0" if i in hidden else ch for i, ch in enumerate(text)))[:200]


def _one_line(text: str) -> str:
    return " ".join(_UNSTORABLE.sub("", text).split())


def _token_count(usage: Any, name: str) -> int | None:
    """서버마다 usage 의 형식이 다르다. DB 에 담을 수 있는 수가 아니면 없는 것으로 본다."""
    value = usage.get(name) if isinstance(usage, dict) else None
    return value if type(value) is int and 0 <= value < 2**31 else None


def _provider_message(raw: bytes) -> str:
    """오류 본문의 설명. {"error": {"message": …}}, {"error": "…"}, {"message": "…"} 가 흔하다."""
    try:
        data = json.loads(raw)
        error = data.get("error") or data
        message = error.get("message") if isinstance(error, dict) else error
    except (ValueError, AttributeError, RecursionError):
        return ""
    return message if isinstance(message, str) else ""
