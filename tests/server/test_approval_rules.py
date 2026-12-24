"""신청할 수 있는 조건과 신청 뒤의 처리 규칙."""
from __future__ import annotations

import pytest

from swinventory.common.models import PackageRecord
from tests.server.approvals import office, product

DESK = product("CorpDesk")
PURPOSE = "고객 문서를 작성합니다."


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


# --- 신청 조건은 대상 서버에서 본다 ---

@pytest.mark.parametrize("elsewhere, here, status", [("library", "application", 201), ("application", "library", 422)])
def test_the_requested_server_decides_whether_software_can_be_requested(site, elsewhere, here, status):
    for host_id, package_type in (("a-first", elsewhere), ("z-target", here)):
        site.install(host_id, PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type=package_type))
    tool = product("report-tool", "3.1")
    assert site.submit("alice", "z-target", tool).status_code == status
    request = {**tool, "host_ids": ["z-target"], "purpose": PURPOSE}
    assert site.post("bob", "/v1/software-requests", request).status_code == status


def test_an_administrator_classification_overrides_the_reported_type(site):
    site.install("lib1", PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type="library"))
    site.classify("report-tool")
    assert site.submit("alice", "lib1", product("report-tool", "3.1")).status_code == 201
