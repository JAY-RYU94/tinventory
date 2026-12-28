"""서버를 찾는 검색은 어느 목록에서나 이름의 일부와 ID 의 앞부분을 본다."""
from __future__ import annotations

import pytest

from tests.server.approvals import ApprovalSite, product
from tests.server.conftest import Clock, dpkg, make_snapshot

DB1, WEB1 = "9c0f44e3bfcf2786e5e69340a1e8250e", "250244E3BFCF2786DB1E5E69340A1E85"
DESK = product("CorpDesk")


@pytest.fixture(scope="module")
def site(shared_repo):
    """db1 과 web1 두 대. web1 의 ID 한가운데에는 db1 이 우연히 들어 있다. CorpDesk 는 곧 끝나는 승인이 있고 CorpNotes 는 승인이 없다."""
    site = ApprovalSite(shared_repo, Clock())
    for host_id, hostname in ((DB1, "db1"), (WEB1, "web1")):
        snapshot = make_snapshot(host_id=host_id, hostname=f"{hostname}.example", at=site.clock.now, packages=[dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0")])
        assert site.post("ingest", "/v1/ingest", snapshot.to_dict()).status_code == 200
    for name in ("CorpDesk", "CorpNotes"):
        site.classify(name)
    site.allow_hosts("kim", DB1, WEB1)
    for host_id in (DB1, WEB1):
        site.approved("kim", host_id, DESK, days=10)
    return site


@pytest.mark.parametrize("path, params", [
    ("/v1/hosts", {}), ("/v1/kernels/hosts", {}), ("/v1/software-installations", {"name": "CorpDesk", "version": "1.0"}),
    ("/v1/software-approvals/unapproved/hosts", {}), ("/v1/software-approvals/expiring", {}),
])
def test_a_server_is_found_by_its_name_or_the_start_of_its_number(site, path, params):
    def found(q: str) -> set[str]:
        answer = site.get("read", path, **params, q=q)
        return {row["host_id"] for row in (answer if isinstance(answer, list) else answer["items"])}

    assert found("example") == {DB1, WEB1}
    assert found("DB1") == {DB1}, "번호는 무작위 16진수라 한가운데까지 찾으면 상관없는 서버가 섞인다"
    assert found("250244e3") == found(WEB1) == {WEB1}
