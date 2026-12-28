from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from swinventory.server.ai.config import AiConfigError, AiConfigStore, AiSettingsIn
from swinventory.server.ai.service import ReportService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.policy import KernelPolicy, KernelPolicyStore, PolicyError
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.setting_store import SettingUpdate


class KernelRuleIn(BaseModel):
    os: str = Field(max_length=64, description="계열(debian, rhel, windows)이나 배포판(ubuntu, rocky …) 이름. 버전을 나누려면 뒤에 붙인다"
                                               "(rhel:8, ubuntu:22.04, windows:2022). *=나머지 모든 OS. 자세히 적은 규칙이 먼저다")
    min_kernel: str = Field(max_length=128, description="uname -r 형식의 최소 커널. 클라우드·실시간 커널처럼 번호를 따로 매기는 커널은 그 이름을 "
                                                        "적은 규칙(5.15.0-1050-aws)으로만 판정한다")


class PolicyIn(SettingUpdate):
    rules: list[KernelRuleIn] = Field(max_length=100)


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
        policy, revision = policy_store.read()
        return {"rules": policy.to_dicts(), "revision": revision}

    @router.put("/kernel-policy", dependencies=admin)
    def put_policy(body: PolicyIn, record: Recorder = Depends(access.audited)) -> dict:
        """OS 별 최소 허용 커널(실행 중 커널 기준). 빈 목록이면 하한선 없음. 저장 즉시 모든 화면·리포트에 반영된다."""
        try:
            policy = KernelPolicy.from_dicts([rule.model_dump() for rule in body.rules])
        except PolicyError as exc:
            raise HTTPException(422, str(exc)) from None
        with repo.transaction():
            changed = policy_store.change(lambda _: policy, body.expected_revision)
            record("settings.kernel_policy", "setting", "kernel_policy", before={"rules": changed.before.to_dicts()}, after={"rules": policy.to_dicts()})
        return {"rules": policy.to_dicts(), "revision": changed.revision}

    @router.get("/ai", dependencies=admin)
    def get_ai() -> dict:
        saved, revision = ai_store.read()
        return {**ai_store.public(saved), "revision": revision}

    @router.put("/ai", dependencies=admin)
    def put_ai(body: AiSettingsIn, record: Recorder = Depends(access.audited)) -> dict:
        try:
            with repo.transaction():
                changed = ai_store.update(body)
                saved = ai_store.public(changed.after)
                record("settings.ai", "setting", "ai", before=ai_store.public(changed.before), after={**saved, **_secret_changes(body)})
        except AiConfigError as exc:
            raise HTTPException(422, str(exc)) from None
        return {**saved, "revision": changed.revision}

    @router.post("/ai/test", dependencies=admin)
    def test_ai() -> dict:
        """저장된 설정으로 예시 리포트를 만들어 본다. 인벤토리는 보내지 않는다. 답이 끝까지 왔는지 알 수 없으면 warning 에 적는다."""
        return reports.test_connection()

    return router
