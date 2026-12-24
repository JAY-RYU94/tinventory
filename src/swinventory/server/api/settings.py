from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from swinventory.server.ai.config import AiConfigError, AiConfigStore, AiSettingsIn
from swinventory.server.ai.service import ReportService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.policy import KernelPolicy, KernelPolicyStore, PolicyError
from swinventory.server.repo.base import InventoryRepository


class PolicyIn(BaseModel):
    rules: list[dict[str, Any]]


def _secret_changes(body: AiSettingsIn) -> dict[str, Any]:
    """값을 드러내지 않고, 비밀값을 새로 넣었다는 사실만 감사 기록에 남긴다."""
    changes: dict[str, Any] = {}
    if body.api_key:
        changes["api_key"] = "새 값 입력"
    if replaced := [h.name for h in body.extra_headers or () if h.value is not None]:
        changes["header_values"] = replaced
    return changes


def build_router(repo: InventoryRepository, access: Access, policy_store: KernelPolicyStore,
                 ai_store: AiConfigStore, reports: ReportService) -> APIRouter:
    router = APIRouter(prefix="/v1/settings")
    admin = [Depends(access.admin)]

    @router.get("/kernel-policy", dependencies=[Depends(access.read)])
    def get_policy() -> dict:
        return {"rules": policy_store.load().to_dicts()}

    @router.put("/kernel-policy", dependencies=admin)
    def put_policy(body: PolicyIn, record: Recorder = Depends(access.audited)) -> dict:
        """OS 계열별 최소 허용 커널(실행 중 커널 기준). 빈 목록이면 하한선 없음. 저장 즉시 모든 화면·리포트에 반영된다."""
        try:
            policy = KernelPolicy.from_dicts(body.rules)
        except PolicyError as exc:
            raise HTTPException(422, str(exc)) from None
        with repo.transaction():
            before = policy_store.load()
            policy_store.save(policy)
            record("settings.kernel_policy", "setting", "kernel_policy", before={"rules": before.to_dicts()}, after={"rules": policy.to_dicts()})
        return {"rules": policy.to_dicts()}

    @router.get("/ai", dependencies=admin)
    def get_ai() -> dict:
        return ai_store.public()

    @router.put("/ai", dependencies=admin)
    def put_ai(body: AiSettingsIn, record: Recorder = Depends(access.audited)) -> dict:
        try:
            with repo.transaction():
                before = ai_store.public()
                saved = ai_store.update(body)
                record("settings.ai", "setting", "ai", before=before, after={**saved, **_secret_changes(body)})
                return saved
        except AiConfigError as exc:
            raise HTTPException(422, str(exc)) from None

    @router.post("/ai/test", dependencies=admin)
    def test_ai() -> dict:
        """저장된 설정으로 예시 리포트를 만들어 본다. 인벤토리는 보내지 않는다. 답이 끝까지 왔는지 알 수 없으면 warning 에 적는다."""
        return reports.test_connection()

    return router
