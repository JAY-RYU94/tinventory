from __future__ import annotations

import re
import threading
import time
from datetime import datetime
from typing import Any, Callable

from swinventory.server.ai.config import AiConfigStore, AiNotConfigured
from swinventory.server.ai.facts import ReportFacts
from swinventory.server.ai.findings import build_action_facts, describe_gaps
from swinventory.server.ai.llm import LlmError, LlmFactory
from swinventory.server.ai.prompt import SAMPLE_FACTS, build_messages
from swinventory.server.audit import Recorder
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

_UNCONFIRMED = "이 AI 서버는 답이 끝까지 왔는지(finish_reason) 알려 주지 않습니다. 리포트가 중간에 끊기지 않았는지 직접 확인하세요."
_NOTHING_TO_DO = "## 조치 필요 항목 없음\n\n수집된 인벤토리에서 조치가 필요한 항목이 확인되지 않았습니다."
_NOTHING_FOUND = "## 확인된 조치 항목 없음\n\n판정할 수 있는 범위에서는 조치할 항목이 확인되지 않았습니다. 아래의 판정하지 못한 부분에는 문제가 있을 수 있습니다."
_GAPS = "## 판정하지 못했거나 온전하지 않은 부분\n\n문제가 없다는 뜻이 아니라, 근거가 없거나 모자라 이 보고서로는 알 수 없는 부분입니다.\n\n"

# 화면(reports.jsx)도 같은 규칙으로 읽는다. 다르게 읽으면 여기서 닫은 코드 블록이 화면에서는 열려 있다.
_OPENING, _CLOSING = re.compile(r"(`{3,}(?=[^`]*$)|~{3,})"), re.compile(r" {0,3}(`{3,}|~{3,})[ \t]*")
_WRAPPER = re.compile(r"`{3,}[ \t]*(markdown|md)[ \t]*", re.IGNORECASE)


class ReportBusy(RuntimeError):
    pass


def _left_open(lines: list[str]) -> tuple[int, str] | None:
    """닫히지 않은 코드 블록이 시작하는 줄과 그것을 닫을 표시."""
    opened = None
    for number, line in enumerate(lines):
        if opened is None:
            if fence := _OPENING.match(line):
                opened = number, fence[1]
        elif (fence := _CLOSING.fullmatch(line)) and fence[1].startswith(opened[1]):
            opened = None
    return opened


def _self_contained(answer: str) -> str:
    """AI 가 쓴 글의 코드 블록을 그 글 안에서 끝낸다. 열린 채로 두면 서버가 이어 적는 부분까지 코드가 된다.
    답 전체를 ```markdown 으로 감싸는 모델이 있어 그 껍데기는 벗긴다."""
    lines = written = re.split(r"\r\n?|\n", answer)
    if _WRAPPER.fullmatch(lines[0]):
        inside = lines[1:]
        if (left := _left_open(inside)) and not inside[left[0]].strip("` \t"):  # 껍데기를 닫는 줄이다
            del inside[left[0]]
        if any(map(str.strip, inside)):
            lines = inside
    if left := _left_open(lines):
        lines = [*lines, left[1]]
    return answer if lines is written else "\n".join(lines)


class ReportService:
    """리포트 생성. 동시에 하나만 돌린다(비용·중복 방지; 프로세스 단위 잠금)."""

    def __init__(self, repo: InventoryRepository, ai_store: AiConfigStore, facts: ReportFacts, llm_factory: LlmFactory, clock: Callable[[], datetime]):
        self._repo, self._ai, self._facts = repo, ai_store, facts
        self._factory, self._clock = llm_factory, clock
        self._lock = threading.Lock()

    def facts(self) -> dict[str, Any]:
        return self._facts.build()

    def test_connection(self) -> dict[str, Any]:
        """리포트와 같은 방법으로 예시 리포트를 만들어 본다. 짧은 인사로는 출력 한도·제한 시간·필터에 걸리는 설정을 찾지 못한다."""
        try:
            cfg = self._ai.resolve()
            started = time.monotonic()
            result = self._factory(cfg).complete(*build_messages(SAMPLE_FACTS))
        except (AiNotConfigured, LlmError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "model": cfg.model, "latency_ms": int((time.monotonic() - started) * 1000),
                "warning": None if result.finish_known else _UNCONFIRMED}

    def generate(self, record: Recorder) -> dict[str, Any]:
        if not self._lock.acquire(blocking=False):
            raise ReportBusy("다른 리포트를 만드는 중입니다. 끝난 뒤 다시 시도하세요.")
        try:
            cfg = self._ai.resolve()                       # AiNotConfigured
            facts = self.facts()
            action_facts, gaps = build_action_facts(facts), describe_gaps(facts)
            if action_facts["action_items"]:
                result = self._factory(cfg).complete(*build_messages(action_facts))  # LlmError
                model, sections = cfg.model, [*([] if result.finish_known else [f"**{_UNCONFIRMED}**"]), _self_contained(result.text)]
                prompt_tokens, completion_tokens = result.prompt_tokens, result.completion_tokens
            else:
                # 조치가 없으면 인벤토리를 외부 AI 로 보내지 않고 규칙 기반 결과만 기록한다.
                model, sections = "규칙 판정 (AI 미호출)", [_NOTHING_FOUND if gaps else _NOTHING_TO_DO]
                prompt_tokens = completion_tokens = None
            if gaps:
                sections.append(_GAPS + "\n".join(f"- {gap}" for gap in gaps))
            report_facts = {**facts, "ai_input": action_facts}
            with self._repo.transaction():
                report_id = self._repo.add_report(normalize_ts(self._clock()), model, "\n\n".join(sections), report_facts,
                                                  prompt_tokens, completion_tokens)
                record("report.create", "report", report_id, after={"model": model})
            return self._repo.get_report(report_id)
        finally:
            self._lock.release()
