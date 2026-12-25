#!/usr/bin/env python3
"""OpenAI 호환 가짜 서버(데모·종단 검증용). 서버가 보낸 조치 항목을 시스템 프롬프트가 요구하는 모양의 리포트로 옮겨 적는다.

    python3 scripts/fake_openai.py --port 8199      # 서버 설정: base_url http://127.0.0.1:8199/v1, trust_zone internal
받은 요청마다 모델명과, 기대한 API 키·추가 헤더가 왔는지만 표준 출력에 적는다. 값 자체는 적지 않는다.
"""
from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def write_report(prompt: str) -> str:
    facts = re.search(r"<inventory_facts>\n(.*)\n</inventory_facts>", prompt, re.S)
    items = json.loads(facts.group(1))["action_items"]
    lines = ["## 1. 핵심 요약", f"조치가 필요한 항목은 {', '.join(item['title'] for item in items)}입니다.", "", "## 2. 조치 권고"]
    for number, item in enumerate(items, 1):
        lines += ["", f"### {number}. {item['title']}", f"- 규모: {item['count']} {item['count_label']}", f"- 대상: {_targets(item)}",
                  *([f"- 근거: {item['note']}"] if "note" in item else []), f"- 권고 조치: {item['recommended_action']}"]
    return "\n".join(lines)


def _targets(item: dict) -> str:
    if "targets" not in item:
        return "세부 목록 없음"
    names = [next((target[key] for key in ("name", "hostname", "cve_id", "ip") if key in target), None) or f"{target['proto']}/{target['port']}"
             for target in item["targets"]["items"]]
    return ", ".join(f"`{name}`" for name in names) + (f" 등 전체 {item['targets']['count']} 가운데 일부" if item["targets"]["truncated"] else "")


class FakeOpenAI(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], expect_key: str = "", expect_header: str = ""):
        super().__init__(address, _Handler)
        self.authorization = f"Bearer {expect_key}" if expect_key else None
        self.header, _, self.header_value = expect_header.partition("=")


class _Handler(BaseHTTPRequestHandler):
    server: FakeOpenAI

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key_ok = self.server.authorization in (None, self.headers.get("Authorization"))
        header_ok = not self.server.header or self.headers.get(self.server.header) == self.server.header_value
        print(f"POST {self.path} model={body['model']} key_ok={key_ok} custom_header_ok={header_ok}", flush=True)
        payload = json.dumps({"choices": [{"message": {"content": write_report(body["messages"][-1]["content"])}, "finish_reason": "stop"}],
                              "model": body["model"], "usage": {"prompt_tokens": 100, "completion_tokens": 50}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8199)
    parser.add_argument("--expect-key", default="", help="와야 하는 API 키")
    parser.add_argument("--expect-header", default="", help="와야 하는 추가 헤더(이름=값)")
    args = parser.parse_args()
    server = FakeOpenAI((args.host, args.port), args.expect_key, args.expect_header)
    print(f"fake openai on {args.host}:{args.port}", flush=True)
    server.serve_forever()
