from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any, Callable

from swinventory.server.ai.config import AiConfigStore, AiNotConfigured
from swinventory.server.ai.facts import build_action_facts, build_facts
from swinventory.server.ai.llm import LlmError, LlmFactory
from swinventory.server.ai.prompt import SAMPLE_FACTS, build_messages
from swinventory.server.audit import Recorder
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

_UNCONFIRMED = "이 AI 서버는 답이 끝까지 왔는지(finish_reason) 알려 주지 않습니다. 리포트가 중간에 끊기지 않았는지 직접 확인하세요."


class ReportBusy(RuntimeError):
    pass


class ReportService:
    """리포트 생성. 동시에 하나만 돌린다(비용·중복 방지; 프로세스 단위 잠금)."""

    def __init__(self, repo: InventoryRepository, ai_store: AiConfigStore, load_policy: Callable[[], KernelPolicy],
                 llm_factory: LlmFactory, clock: Callable[[], datetime], stale_after_hours: float):
        self._repo, self._ai, self._policy = repo, ai_store, load_policy
        self._factory, self._clock, self._stale = llm_factory, clock, stale_after_hours
        self._lock = threading.Lock()

    def facts(self) -> dict[str, Any]:
        return build_facts(self._repo, self._policy(), now=self._clock(), stale_after_hours=self._stale)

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
            action_facts = build_action_facts(facts)
            if action_facts["action_items"]:
                result = self._factory(cfg).complete(*build_messages(action_facts))  # LlmError
                notice = "" if result.finish_known else f"**{_UNCONFIRMED}**\n\n"
                model, markdown = cfg.model, notice + result.text
                prompt_tokens, completion_tokens = result.prompt_tokens, result.completion_tokens
            else:
                # 조치가 없으면 인벤토리를 외부 AI 로 보내지 않고 규칙 기반 결과만 기록한다.
                model = "규칙 판정 (AI 미호출)"
                markdown = "## 조치 필요 항목 없음\n\n현재 수집된 인벤토리에서 사전 정의된 조치 조건이 확인되지 않았습니다. 수집되지 않은 데이터는 평가할 수 없습니다."
                prompt_tokens = completion_tokens = None
            report_facts = {**facts, "ai_input": action_facts}
            with self._repo.transaction():
                report_id = self._repo.add_report(normalize_ts(self._clock()), model, markdown, report_facts,
                                                  prompt_tokens, completion_tokens)
                record("report.create", "report", report_id, after={"model": model})
            return self._repo.get_report(report_id)
        finally:
            self._lock.release()
