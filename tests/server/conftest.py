import os
import threading
import traceback
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest
from sqlalchemy import Engine, event, func, select, text
from sqlalchemy.sql import ClauseElement

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, OsInfo, PackageRecord, Snapshot
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.secrets import SecretBox
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.guard import misused

T0 = datetime(2026, 11, 5, 0, 0, 0, tzinfo=timezone.utc)
DATA_KEY = "dHR0" * 10 + "dHQ="  # 시험 DB 의 자료를 암호화하는 키. 같은 DB 로 서버를 띄우는 시험도 이 키를 준다
DATA_BOX = SecretBox(DATA_KEY)
SYSTEMS = {  # 취약점 공지에 적히는 배포판 이름 → 에이전트가 보내는 OS. 뒤의 셋은 판정하지 못하는 OS 다
    "Debian:13": OsInfo("debian", "Debian GNU/Linux 13 (trixie)", "13"),
    "Debian:12": OsInfo("debian", "Debian GNU/Linux 12 (bookworm)", "12"),
    "Debian:11": OsInfo("debian", "Debian GNU/Linux 11 (bullseye)", "11"),
    "Debian:7": OsInfo("debian", "Debian GNU/Linux 7 (wheezy)", "7"),
    "Ubuntu:22.04:LTS": OsInfo("debian", "Ubuntu 22.04.5 LTS", "22.04"),
    "Ubuntu:20.04:LTS": OsInfo("debian", "Ubuntu 20.04.6 LTS", "20.04"),
    "Ubuntu:23.10": OsInfo("debian", "Ubuntu 23.10", "23.10"),
    "Rocky Linux:9": OsInfo("rhel", "Rocky Linux 9.4 (Blue Onyx)", "9.4"),
    "Rocky Linux:8": OsInfo("rhel", "Rocky Linux 8.10 (Green Obsidian)", "8.10"),
    "AlmaLinux:8": OsInfo("rhel", "AlmaLinux 8.10 (Cerulean Leopard)", "8.10"),
    "Windows": OsInfo("windows", "Microsoft Windows Server 2022 Standard", "21H2"),
    "RHEL": OsInfo("rhel", "Red Hat Enterprise Linux 9.4 (Plow)", "9.4"),
    "Amazon": OsInfo("rhel", "Amazon Linux 2023", "2023"),
    "Unknown": OsInfo("linux", "Corp Linux", "1.0"),
}


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


@pytest.fixture(scope="package", autouse=True)  # 이 폴더의 시험에만. 화면 시험은 홈에서 브라우저를 찾는다
def _own_home(tmp_path_factory):
    """키 파일의 기본 자리는 홈이다. 시험이 개발자의 키를 읽거나 그 자리에 새 키를 만들지 않게 한다."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
        yield


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def quick_passwords(monkeypatch):
    """로그인이 많지만 비밀번호 계산은 주제가 아닌 시험의 시간을 줄인다. 실제 횟수는 test_accounts 가 지킨다."""
    monkeypatch.setattr("swinventory.server.accounts.passwords.ITERATIONS", 1_000)


TEST_DB_URL = os.environ.get("SWINV_TEST_DB_URL")  # 예: postgresql+psycopg://u:p@127.0.0.1:55432/swinv_test


def _worker_db_url(url: str) -> str:
    """pytest-xdist 워커마다 PostgreSQL 스키마를 따로 쓴다. 매 테스트가 테이블을 지우므로 나눠 쓰면 서로 깨뜨린다."""
    worker = os.environ.get("PYTEST_XDIST_WORKER", "")
    if not worker or not url.startswith("postgresql"):
        return url
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if "options" in parsed.query:  # 이미 이 워커의 스키마로 바꾼 주소다
        return url
    engine = create_engine(parsed)
    with engine.begin() as c:
        c.execute(text(f'CREATE SCHEMA IF NOT EXISTS "test_{worker}"'))
    engine.dispose()
    return parsed.update_query_dict({"options": f"-csearch_path=test_{worker}"}).render_as_string(hide_password=False)


if TEST_DB_URL:
    # 환경변수를 직접 읽는 테스트도 같은 스키마를 보게 한다
    TEST_DB_URL = os.environ["SWINV_TEST_DB_URL"] = _worker_db_url(TEST_DB_URL)


_SHAPE_SQL = """SELECT md5(string_agg(c.relname || '.' || a.attname || ':' || format_type(a.atttypid, a.atttypmod), ',' ORDER BY c.relname, a.attname))
    FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    WHERE c.relkind IN ('r', 'i') AND c.relnamespace = current_schema()::regnamespace"""
_clean_shape: list[str] = []


def _empty_tables(engine, metadata) -> None:
    """PostgreSQL 테이블을 비운다. 앞 테스트가 구조를 바꿨으면(이관 시험) 전부 다시 만든다."""
    from sqlalchemy import text

    with engine.begin() as c:
        if _clean_shape and c.execute(text(_SHAPE_SQL)).scalar_one() == _clean_shape[0]:
            c.execute(text(f"TRUNCATE {', '.join(t.name for t in metadata.sorted_tables if t.name != 'data_protection_state')} RESTART IDENTITY CASCADE"))
            return
    metadata.drop_all(engine)
    metadata.create_all(engine)
    SqlInventoryRepository(engine, box=DATA_BOX)  # 암호화 키의 확인값을 적는다
    with engine.connect() as c:
        _clean_shape[:] = [c.execute(text(_SHAPE_SQL)).scalar_one()]


@contextmanager
def _one_connection_each(repo):
    """연결을 쥔 채 또 하나를 구하는 자리를 지난 시험은 실패한다. 몰린 요청끼리 서로가 쥔 연결을 기다리며 서버가 멈추는 자리다."""
    holding, twice = set(), []

    def taken(*_):
        if (thread := threading.get_ident()) in holding:
            twice.append("".join(traceback.format_stack(limit=25)))
        holding.add(thread)

    event.listen(repo._engine, "checkout", taken)
    event.listen(repo._engine, "checkin", lambda *_: holding.discard(threading.get_ident()))
    yield repo
    assert not twice, f"한 요청이 DB 연결을 둘 쥐었다:\n{twice[0]}"


@pytest.fixture
def repo():
    """기본은 SQLite 인메모리. SWINV_TEST_DB_URL 이 있으면 그 DB(PostgreSQL 등)로 같은 테스트를 돌린다."""
    if not TEST_DB_URL:
        with _one_connection_each(SqlInventoryRepository.from_url("sqlite://", box=DATA_BOX)) as r:
            yield r
        return
    from sqlalchemy.engine import make_url

    # 매 테스트마다 모든 테이블을 DROP 하므로 운영 DB 를 가리키면 치명적이다 — 이름에 test 가 없으면 거부.
    if "test" not in (make_url(TEST_DB_URL).database or "").lower():
        pytest.exit(f"SWINV_TEST_DB_URL 의 DB 이름에 'test' 가 있어야 한다: {TEST_DB_URL}", returncode=2)
    from swinventory.server.repo.schema import metadata

    r = SqlInventoryRepository.from_url(TEST_DB_URL, box=DATA_BOX)
    _empty_tables(r._engine, metadata)
    with _one_connection_each(r):
        yield r
    r._engine.dispose()


@pytest.fixture(scope="module")
def shared_repo():
    """한 파일의 읽기 전용 테스트가 함께 쓰는 저장소. 데이터를 바꾸는 테스트는 repo 를 쓴다(서로 영향을 주지 않게)."""
    if not (TEST_DB_URL or "").startswith("postgresql"):
        with _one_connection_each(SqlInventoryRepository.from_url("sqlite://", box=DATA_BOX)) as r:
            yield r
        return
    from uuid import uuid4

    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    name, admin = f"test_{uuid4().hex}", create_engine(TEST_DB_URL)
    with admin.begin() as c:
        c.execute(text(f'CREATE SCHEMA "{name}"'))
    query = {k: v for k, v in make_url(TEST_DB_URL).query.items() if k != "options"}
    url = make_url(TEST_DB_URL).set(query={**query, "options": f"-csearch_path={name}"})
    repo = SqlInventoryRepository.from_url(url.render_as_string(hide_password=False), box=DATA_BOX)
    try:
        with _one_connection_each(repo):
            yield repo
    finally:
        repo._engine.dispose()
        with admin.begin() as c:
            c.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
        admin.dispose()


@pytest.fixture
def empty_engines(tmp_path):
    """테이블이 하나도 없는 DB 둘. PostgreSQL 이면 이 테스트만 쓰는 스키마를 만들고 끝나면 지운다."""
    from uuid import uuid4

    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    if not (TEST_DB_URL or "").startswith("postgresql"):
        engines = [create_engine(f"sqlite:///{tmp_path / name}") for name in ("old.db", "new.db")]
        yield tuple(engines)
        for engine in engines:
            engine.dispose()
        return
    admin, names = create_engine(TEST_DB_URL), [f"test_{uuid4().hex}" for _ in range(2)]
    with admin.begin() as c:
        for name in names:
            c.execute(text(f'CREATE SCHEMA "{name}"'))
    query = {k: v for k, v in make_url(TEST_DB_URL).query.items() if k != "options"}
    engines = [create_engine(make_url(TEST_DB_URL).set(query={**query, "options": f"-csearch_path={name}"})) for name in names]
    try:
        yield tuple(engines)
    finally:
        for engine in engines:
            engine.dispose()
        with admin.begin() as c:
            for name in names:
                c.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
        admin.dispose()


@pytest.fixture
def service(repo, clock):
    return IngestService(repo, clock=clock)


@pytest.fixture
def install(service, clock):
    """SYSTEMS 의 OS 로 서버 한 대를 만들고 패키지를 설치한다. 같은 서버로 다시 부르면 목록을 바꾼다."""
    def run(host_id, system, *packages):
        clock.advance(minutes=1)
        sources = {package.source for package in packages} | {"dpkg", "rpm", "npm"}
        service.ingest(replace(make_snapshot(host_id=host_id, hostname=host_id, at=clock(), packages=packages, sources=sorted(sources)), os=SYSTEMS[system]))
    return run


def analyze(repo) -> None:
    """PostgreSQL 이 문장의 순서를 고를 때 보는 통계를 만든다. 없으면 표마다 늘 몇 줄뿐이라고 본다."""
    with repo._engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text("ANALYZE installed_packages, software_requests, software_request_hosts, vulnerability_cves, kev_entries, "
                          "vulnerability_lookups, vulnerability_findings"))


@pytest.fixture
def steps_taken(repo):
    """SQLite 가 무엇을 읽으며 실행한 명령의 수(100개를 하나로 센다). 시간과 달리 실행할 때마다 같다."""
    if repo._engine.dialect.name != "sqlite":
        pytest.skip("SQLite 가 실행한 명령을 센다")
    connection = repo._engine.raw_connection().driver_connection  # 인메모리 DB 는 모든 요청이 이 연결 하나를 쓴다

    def run(read) -> int:
        steps = []
        connection.set_progress_handler(lambda: steps.append(1), 100)
        try:
            read()
        finally:
            connection.set_progress_handler(None, 0)
        return len(steps)
    return run


_HARD_PRESSED = {"work_mem": "64kB", "hash_mem_multiplier": "1", "cpu_tuple_cost": "1", "max_parallel_workers_per_gather": "2",
                 **dict.fromkeys(("min_parallel_table_scan_size", "min_parallel_index_scan_size", "parallel_setup_cost", "parallel_tuple_cost"), "0")}


@pytest.fixture
def rows_handled(repo):
    """자료가 큰 것처럼 순서를 고르게 한 PostgreSQL 이 문장 하나를 처리하며 지나간 줄 수(여러 문장이면 가장 큰 것).

    찾은 것을 해시로 담지 못하거나 앞의 몇 줄만 빨리 찾으려 들면, 줄마다 처음부터 훑어 (줄 수 × 찾은 수)가 된다. 자료가 적으면 그 순서를 고르지
    않아서, 메모리를 줄이고 줄마다 드는 비용과 병렬 작업의 값을 바꾼다."""
    if repo._engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL 이 고르는 순서를 본다")

    def passed(node) -> int:
        # 읽고 나서 조건에 걸러진 줄은 따로 적힌다. 빼면 줄마다 처음부터 찾지만 아무것도 맞지 않는 문장이 0줄로 보인다.
        read = node["Actual Rows"] + sum(count for name, count in node.items() if name.startswith("Rows Removed by"))
        return read * node["Actual Loops"] + sum(map(passed, node.get("Plans", ())))

    def run(read, **settings: str) -> int:
        """settings 는 이 문장에만 쓰는 PostgreSQL 의 설정이다."""
        most = []

        def explain(conn, cursor, statement, parameters, context, executemany):
            if statement.startswith(("SELECT", "WITH")):
                cursor.execute("EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) " + statement, parameters)
                most.append(passed(cursor.fetchone()[0][0]["Plan"]))

        analyze(repo)
        with repo.snapshot():
            with repo._conn() as conn:
                conn.execute(select(*(func.set_config(name, value, True) for name, value in {**_HARD_PRESSED, **settings}.items())))
            event.listen(repo._engine, "before_cursor_execute", explain)
            try:
                read()
            finally:
                event.remove(repo._engine, "before_cursor_execute", explain)
        return max(most)
    return run


def put_setting(repo, key: str, value: str) -> None:
    """예전 버전이나 깨진 값처럼 화면으로는 저장할 수 없는 설정을 넣는다."""
    assert repo.replace_setting(key, repo.get_setting(key), value, normalize_ts(T0))


def make_snapshot(*, host_id="h1", at=T0, packages=(), sources=("dpkg",), kernel="5.15-91",
                  installed=None, reboot=False, errors=None, collected=None, os_=True,
                  hostname="web01", os_family="debian", interfaces=None, ports=None, hardware=None, containers=None, k8s=None,
                  warnings=None, truncated=(), disabled=()) -> Snapshot:
    if collected is None:
        collected = ["os", "kernel", *[f"software.{s}" for s in sources]]
        # interfaces/ports 를 넘기면 그 수집기가 성공한 것으로 본다(빈 목록도 '성공, 없음'이다). None 이면 수집 안 함.
        collected += (["network.interfaces"] if interfaces is not None else []) + (["network.ports"] if ports is not None else [])
        collected += ["hardware"] if hardware is not None else []
        collected += ["containers"] if containers is not None else []
    inst = tuple(installed) if installed is not None else (kernel,)
    return Snapshot(
        host_id=host_id, hostname=hostname, collected_at=at.isoformat(), agent_version="0.1.0",
        os=OsInfo(os_family, "Ubuntu 22.04" if os_family == "debian" else "Rocky Linux 9.4", "22.04") if os_ else None,
        kernel=KernelInfo(kernel, inst, reboot) if kernel else None,
        packages=list(packages), interfaces=list(interfaces or []), ports=list(ports or []), hardware=hardware, containers=list(containers or []), k8s=k8s,
        collected=list(collected), errors=dict(errors or {}), warnings=dict(warnings or {}), truncated=list(truncated), disabled=list(disabled),
    )


def dpkg(name, version, arch="amd64"):
    return PackageRecord("dpkg", name, version, arch)


def rpm(name, version, arch="x86_64"):
    return PackageRecord("rpm", name, version, arch)


def iface(name="eth0", mac="02:42:ac:11:00:02", addresses=("10.0.0.5/24",), state="up"):
    return NetworkInterface(name, mac, state, tuple(addresses))


def port(proto, number, bind="0.0.0.0"):
    return ListeningPort(proto, number, bind)


def hw(kind="physical", serial="", fqdn="", virt="", vendor="Dell Inc.", model="PowerEdge R740"):
    from swinventory.common.hardware import domain_of
    return HardwareInfo(kind, virt, vendor, model, serial, fqdn, domain_of(fqdn))


def ctr(name="app", image="nginx:1.25", *, cid=None, state="running", pod="", namespace="", runtime="containerd", digest=""):
    return ContainerRecord(runtime, cid or sha256(f"{name} {image}".encode("utf-8", "surrogatepass")).hexdigest()[:12], name, image,
                           "sha256:" + "c" * 64, digest, state, "2026-11-06T10:00:00+00:00", pod, namespace)


def k8s(cluster="a" * 64, api="https://10.0.0.1:6443", version="v1.29.3", runtime="containerd"):
    return K8sNodeInfo(cluster, api, version, runtime)


@pytest.fixture
def file_repo(repo, tmp_path):
    """동시 요청 시험용. 인메모리 SQLite 는 연결 하나를 스레드가 함께 써서 한 요청이 다른 요청의 트랜잭션을 되돌린다."""
    return repo if TEST_DB_URL else SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'server.db'}", box=DATA_BOX)


@event.listens_for(Engine, "before_execute")
def _no_comparing_ciphertext(_conn, statement, *_):
    """암호화한 열을 견주는 문장이 나가면 그 시험은 실패한다. DB 는 말없이 0건이나 틀린 순서를 준다."""
    if isinstance(statement, ClauseElement) and (names := misused(statement)):
        raise AssertionError(f"암호화한 열을 SQL 이 견준다: {sorted(names)}\n{statement}")
