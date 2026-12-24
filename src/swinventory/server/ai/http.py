"""AI 서버와의 HTTP 통신."""
from __future__ import annotations

import asyncio
import json
import socket
import ssl
from typing import Iterator, Mapping

import httpx

_MAX_RESPONSE_MB = 8
_CONNECT_SECONDS = 10.0  # 방화벽이 패킷을 버리면 거절도 오지 않는다. 답을 기다리는 시간과 따로 끊어야 연결이 안 된다고 알릴 수 있다.

_REASONS: tuple[tuple[type[Exception] | tuple[type[Exception], ...], str], ...] = (  # 앞의 것이 더 구체적이다
    (httpx.ProxyError, "프록시가 AI 서버로 가는 연결을 거부했습니다. 서버의 HTTPS_PROXY 설정과 프록시의 허용 목록을 확인하세요."),
    (ssl.SSLCertVerificationError, "AI 서버의 인증서를 믿을 수 없습니다. 사내에서 발급한 인증서라면 사설 CA 파일을 지정하고, 아니면 인증서의 호스트 이름과 유효 기간을 확인하세요."),
    (ssl.SSLError, "AI 서버와 TLS 연결을 맺지 못했습니다. 엔드포인트가 https 를 받는 포트인지, 클라이언트 인증서를 요구하는지 확인하세요."),
    (socket.gaierror, "AI 서버의 호스트 이름을 찾지 못했습니다. 엔드포인트의 철자와 서버의 DNS·프록시 설정을 확인하세요."),
    ((httpx.ConnectError, httpx.ConnectTimeout), "AI 서버에 연결하지 못했습니다. 엔드포인트의 호스트와 포트, 방화벽과 프록시를 확인하세요."),
    (httpx.HTTPError, "AI 서버가 답을 끝까지 보내지 않고 연결을 끊었습니다. 다시 시도하고, 계속되면 AI 서버와 중간 프록시의 상태를 확인하세요."),
)


class AiHttpError(Exception):
    """응답을 끝까지 받지 못했다. 문구는 화면에 그대로 보인다. detail 은 로그에 남길 원인이며 비밀값이 섞여 있을 수 있다."""

    def __init__(self, message: str, detail: str = ""):
        super().__init__(message)
        self.detail = detail


class AiHttp:
    def __init__(self, verify: bool = True, ca_file: str | None = None):
        self._tls = ssl.create_default_context(cafile=ca_file)
        if not verify:
            self._tls.check_hostname = False
            self._tls.verify_mode = ssl.CERT_NONE

    def post_json(self, url: str, body: dict, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        """상태 코드와 본문을 돌려준다. 4xx·5xx 도 예외가 아니다.

        timeout 은 연결부터 마지막 바이트까지의 시간(초)이고, 넘기면 TimeoutError 다. 응답을 끝까지 받지 못하면 AiHttpError.
        """
        # asyncio.run 은 끝날 때 이름 조회 스레드를 기다린다. DNS 가 멈추면 제한 시간을 넘기므로 루프를 직접 닫는다.
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(self._exchange(url, json.dumps(body).encode(), headers, timeout))
        except (httpx.LocalProtocolError, UnicodeError):
            # 이 예외의 문구에는 헤더 값이 그대로 들어 있어 원인으로도 넘기지 않는다.
            raise AiHttpError("추가 HTTP 헤더에 보낼 수 없는 글자가 있습니다. 설정에서 헤더 값을 다시 입력하세요.") from None
        except (httpx.HTTPError, ssl.SSLError) as exc:
            causes = list(_causes(exc))
            message = next(message for kind, message in _REASONS if any(isinstance(cause, kind) for cause in causes))
            root = causes[-1]
            roots = root.exceptions if isinstance(root, ExceptionGroup) else [root]  # 주소가 여럿인 호스트는 주소마다의 원인이 묶여 온다
            raise AiHttpError(message, "; ".join(f"{type(each).__name__}: {each}" for each in roots)) from exc
        finally:
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()

    async def _exchange(self, url: str, content: bytes, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        fields = [(name.encode("ascii"), value.encode("latin-1")) for name, value in headers.items()]
        # httpx 의 제한 시간은 조각 하나를 기다리는 시간이라, 조금씩 오는 답은 끝나지 않는다. 전체를 바깥에서 끊는다.
        async with (asyncio.timeout(timeout), self._client() as client,
                    client.stream("POST", url, content=content, headers=fields) as response):
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > _MAX_RESPONSE_MB * 1024 * 1024:
                    raise AiHttpError(f"AI 서버의 답이 {_MAX_RESPONSE_MB}MB 를 넘어 받기를 멈췄습니다. 엔드포인트가 OpenAI 호환 API 인지 확인하세요.")
            return response.status_code, bytes(body)

    def _client(self) -> httpx.AsyncClient:
        try:
            # 리다이렉트를 따라가면 인증 헤더가 다른 서버로 간다. 압축된 답은 작은 조각 하나가 크기 상한을 크게 넘길 수 있어 청하지 않는다.
            return httpx.AsyncClient(verify=self._tls, timeout=httpx.Timeout(None, connect=_CONNECT_SECONDS), follow_redirects=False,
                                     headers={"Accept-Encoding": "identity"})
        except (httpx.InvalidURL, ValueError, ImportError) as exc:
            raise AiHttpError("서버의 프록시 환경변수(HTTPS_PROXY, NO_PROXY)를 읽을 수 없습니다. 값의 형식을 확인하세요.", type(exc).__name__) from exc


def _causes(exc: BaseException | None) -> Iterator[Exception]:
    while isinstance(exc, Exception):  # 시간 초과의 맨 안쪽에는 오류가 아닌 CancelledError 가 있다
        yield exc
        exc = exc.__cause__ or exc.__context__
