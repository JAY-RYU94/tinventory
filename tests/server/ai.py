"""AI 시험이 함께 쓰는 도구: 앱과 설정, 대역 LLM, 정해 둔 바이트를 그대로 보내는 소켓 서버."""
from __future__ import annotations

import json
import re
import socket
import socketserver
import ssl
import threading
import time

from fastapi.testclient import TestClient

from swinventory.server.ai.llm import LlmResult
from swinventory.server.app import ApiSettings, create_app
from tests.server.access import bearer
from tests.server.conftest import make_snapshot

ING, RD, AD = bearer("ing"), bearer("rd"), bearer("adm")
KEY = "sk-very-secret-key"
GOOD = {"base_url": "https://llm.corp.example/v1", "model": "gpt-oss", "trust_zone": "internal", "api_key": KEY}


class FakeLlm:
    def __init__(self, text="# 리포트\n\n- 요약", fail=None):
        self.text, self.fail, self.calls = text, fail, []

    def __call__(self, config):
        self.config = config
        return self

    def complete(self, system, user):
        self.calls.append((system, user))
        if self.fail:
            raise self.fail
        return LlmResult(self.text, self.config.model, 11, 22)


def make_client(repo, clock, llm, box, *, env=None, allowlist=("llm.corp.example",)):
    s = ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("adm",), ai_endpoint_allowlist=allowlist)
    return TestClient(create_app(repo, s, clock=clock, secret_box=box, llm_factory=llm, env=env or {}))


def push(client, **kw):
    assert client.post("/v1/ingest", json=make_snapshot(**kw).to_dict(), headers=ING).status_code == 200


def save(client, **override):
    return client.put("/v1/settings/ai", json={**GOOD, **override}, headers=AD)


def configure(client, **override):
    r = save(client, **override)
    assert r.status_code == 200, r.text
    return r.json()


def answer_of(report: dict) -> str:
    """리포트에서 AI 가 쓴 부분. 판정하지 못한 부분은 서버가 그 뒤에 적는다."""
    return report["markdown"].partition("\n\n## 판정하지 못했거나")[0]


def completion(text="## 1. 핵심 요약\n\n- `web01` 의 수집 오류를 확인하세요.", **choice) -> dict:
    """완성된 답. choice 로 finish_reason 이나 message 를 바꾼다."""
    return {"model": "gpt-oss", "usage": {"prompt_tokens": 5, "completion_tokens": 7},
            "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop", **choice}]}


def http(payload: object, status: str = "200 OK") -> bytes:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


class AiServer(socketserver.ThreadingTCPServer):
    """요청마다 다음 답을 그대로 보내고 연결을 끊는다. 마지막 답은 되풀이한다.

    중간에 끊기거나 한 바이트씩 오는 답은 HTTP 라이브러리로 만들 수 없어 소켓으로 보낸다.
    delay 는 답하기 전에, pause 는 바이트마다 쉬는 시간(초)이다. 답이 None 이면 상대가 끊을 때까지 아무것도 보내지 않는다.
    parse 가 거짓이면 받은 것을 HTTP 요청으로 읽지 않고 답한다.
    """

    daemon_threads = True
    block_on_close = False

    def __init__(self, *replies: bytes | None, delay: float = 0.0, pause: float = 0.0, parse: bool = True,
                 tls: ssl.SSLContext | None = None):
        super().__init__(("127.0.0.1", 0), _Reply)
        self.replies, self.delay, self.pause, self.parse, self.tls = list(replies), delay, pause, parse, tls
        self.requests: list[tuple[str, dict | None]] = []  # (요청 줄과 머리글, 본문)
        self.sent = 0
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.server_address[1]}/v1"

    def __enter__(self) -> "AiServer":
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.shutdown()
        self.server_close()

    def next_reply(self) -> bytes | None:
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]


class _Reply(socketserver.StreamRequestHandler):
    server: AiServer

    def setup(self) -> None:
        if self.server.tls:
            self.request = self.server.tls.wrap_socket(self.request, server_side=True, do_handshake_on_connect=False)
        super().setup()

    def handle(self) -> None:
        try:
            if self.server.tls:
                self.request.do_handshake()
            self._answer(self.server.next_reply())
        except ssl.SSLError:
            # 악수를 거절한 이유(경보)는 이미 보냈다. 상대가 보낸 것을 읽지 않고 끊으면 경보가 도착하기 전에 연결이 초기화된다.
            while socket.socket.recv(self.request, 65536):
                pass
        except OSError:
            pass  # 상대가 먼저 끊었다

    def _read_head(self) -> str:
        lines = []
        while (line := self.rfile.readline()) != b"\r\n":
            if not line:
                raise ConnectionError("상대가 머리글을 다 보내지 않고 끊었다")   # 끊긴 뒤에는 빈 값이 끝없이 읽힌다
            lines.append(line)
        return b"".join(lines).decode("latin-1")

    def _answer(self, reply: bytes | None) -> None:
        if reply is None:
            while self.request.recv(65536):
                pass
            return
        if self.server.parse:
            head = self._read_head()
            length = re.search(r"(?im)^content-length: (\d+)", head)
            self.server.requests.append((head, json.loads(self.rfile.read(int(length[1]))) if length else None))
        else:
            self.request.recv(65536)
        time.sleep(self.server.delay)
        step = 1 if self.server.pause else 65536
        for start in range(0, len(reply), step):
            self.wfile.write(reply[start:start + step])
            self.server.sent += step
            time.sleep(self.server.pause)
