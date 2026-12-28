"""설치 소프트웨어·커널 버전을 수집해 서버로 보내는 에이전트.

종료 코드:
  0  성공. 서버에 닿지 못해 스풀에 보관한 것도 성공이다
  1  실패. 수집하지 못했거나, 보내지도 보관하지도 못했다
  2  설정 오류
  3  지원하지 않는 플랫폼. enroll 에서는 서버에 연결하지 못한 것도 포함한다
  4  서버가 내용을 거절함(다시 보내지 않는다). enroll 에서는 이미 등록된 서버
  5  보내지 못한 스냅샷이 스풀에 남음(flush, collect --require-delivery)
  6  서버가 토큰을 거부함. 등록을 다시 해야 한다
"""
from __future__ import annotations

import argparse
import logging
import os
import platform
import socket
import sys
import time
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping, Sequence

from swinventory.agent.config import AgentConfig, ConfigError, parse_token
from swinventory.agent.enroll import belongs_to, exchange
from swinventory.agent.masking import MaskingFormatter, TokenMask
from swinventory.agent.orchestrator import SnapshotOrchestrator
from swinventory.agent.profiles import PlatformProfile, UnsupportedPlatformError, detect_profile
from swinventory.agent.runtime.command import CommandRunner, SubprocessRunner
from swinventory.agent.runtime.directory import DirectoryScanner, LocalDirectoryScanner
from swinventory.agent.runtime.fs import FileReader, LocalFileReader
from swinventory.agent.runtime.registry import RegistryReader
from swinventory.agent.transport import (
    HttpClient, HttpsTransport, JsonFileTransport, PermanentTransportError,
    SendOutcome, ServerApi, SpoolError, SpoolingTransport, SqliteSpool, TokenRejectedError, TransportError, UrllibClient, to_json,
)
from swinventory.common.models import Snapshot

log = logging.getLogger("swinventory.agent")

EXIT_OK, EXIT_FAIL, EXIT_CONFIG, EXIT_UNSUPPORTED, EXIT_REJECTED, EXIT_UNDELIVERED, EXIT_TOKEN = range(7)
EXIT_UNREACHABLE = 3  # enroll


def _filled(text: str) -> str:
    """빈 값은 대개 비어 있는 셸 변수다. 정하지 않은 것으로 읽으면 --json-dir 를 주고도 설정에 있는 서버로 보낸다."""
    if not text.strip():
        raise argparse.ArgumentTypeError("값이 비어 있습니다")
    return text


def _seconds(text: str) -> float:
    with suppress(ValueError):
        if 1 <= (seconds := float(text)) <= 604_800:
            return seconds
    raise argparse.ArgumentTypeError("1 이상 604800(7일) 이하의 초로 적으세요")


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=_filled, help="JSON 설정 파일")
    common.add_argument("--server-url", type=_filled)
    common.add_argument("--json-dir", type=_filled, help="개발용: 서버 대신 디렉터리에 JSON 으로 쓴다")
    common.add_argument("--spool-path", type=_filled)
    common.add_argument("-v", "--verbose", action="store_true")

    p = argparse.ArgumentParser(prog="swinventory-agent", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", parents=[common], help="한 번 수집해 전송(기본)")
    collect.add_argument("--require-delivery", action="store_true", help="서버에 닿지 못해 스풀에 보관했으면 5 로 끝낸다")
    sub.add_parser("print", parents=[common], help="수집 결과를 stdout 에 JSON 으로 출력(전송 안 함)")
    sub.add_parser("flush", parents=[common], help="스풀에 쌓인 항목만 재전송")
    run = sub.add_parser("run", parents=[common], help="주기적으로 수집·전송")
    run.add_argument("--interval", type=_seconds, default=3600.0, help="초 단위 주기(기본 3600)")
    run.add_argument("--max-runs", type=int, default=None, help="이 횟수만 실행하고 종료")
    enroll = sub.add_parser("enroll", parents=[common], help="등록 토큰을 이 서버에만 쓰는 수집 토큰으로 바꿔 stdout 에 출력")
    enroll.add_argument("--token-stdin", action="store_true", required=True, help="등록 토큰을 표준 입력에서 읽는다(명령줄은 다른 사용자에게 보인다)")
    return p


def _start_logging(verbose: bool) -> TokenMask:
    mask = TokenMask()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(MaskingFormatter(mask, "%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=[handler])
    return mask


@dataclass(frozen=True)
class _Agent:
    """명령마다 메서드 하나. 종료 코드를 돌려주고, 실패는 예외로 알려 _exit_code 가 바꾼다."""

    cfg: AgentConfig
    profile: Callable[[], PlatformProfile]
    http: HttpClient | None
    clock: Callable[[], datetime]
    mask: TokenMask

    def show(self) -> int:
        print(to_json(self._snapshot().to_dict(), indent=2))
        return EXIT_OK

    def collect(self, require_delivery: bool = False) -> int:
        self.cfg.validate()
        transport = self._server_transport() if self.cfg.server_url else JsonFileTransport(self.cfg.json_dir)
        snapshot = self._snapshot()
        delivered = transport.send(snapshot) is SendOutcome.SENT
        result = "스풀에 보관" if not delivered else "전송 완료" if self.cfg.server_url else "파일로 저장"
        log.info("스냅샷 %s (host=%s, packages=%d, errors=%d)", result, snapshot.host_id, len(snapshot.packages), len(snapshot.errors))
        return EXIT_OK if delivered or not require_delivery else EXIT_UNDELIVERED

    def flush(self) -> int:
        self.cfg.validate(need_server=True)
        try:
            self._server_transport().flush()
        except TokenRejectedError:
            raise
        except (TransportError, SpoolError) as exc:
            log.error("스풀을 다 비우지 못했습니다: %s", exc)
            return EXIT_UNDELIVERED
        return EXIT_OK

    def run(self, interval: float, max_runs: int | None, sleep: Callable[[float], None]) -> int:
        """회차마다 설정한 토큰과 인증서를 다시 읽는다. 어떤 실패도 다음 회차를 막지 않는다."""
        worst, runs = EXIT_OK, 0
        with suppress(KeyboardInterrupt):
            while max_runs is None or runs < max_runs:
                if runs:
                    sleep(interval)
                code = _exit_code(self.collect)
                if code == EXIT_CONFIG and not runs:
                    return code  # 처음부터 틀린 설정은 바로 알린다
                worst, runs = max(worst, code), runs + 1
        return worst

    def enroll(self) -> int:
        """표준 출력에는 쓸 토큰만 낸다. 저장은 부른 쪽(설치 스크립트)이 한다."""
        self.cfg.validate(need_server=True)
        received = parse_token(sys.stdin.buffer.read(), "표준 입력")
        host_id = self.profile().host_id()
        try:
            token = self._stored_token(host_id) or exchange(received, host_id, socket.gethostname(), self._connect(received))
        except TokenRejectedError as exc:
            log.error("서버가 등록 토큰을 거부했습니다. 만료되거나 회수된 토큰이면 서버 등록 화면에서 새 등록 토큰을 받아 다시 실행하세요. 이유: %s", exc)
            return EXIT_TOKEN
        except PermanentTransportError as exc:
            log.error("등록하지 못했습니다. %s", exc)
            return EXIT_REJECTED
        except TransportError as exc:
            log.error("등록하지 못했습니다. 서버 주소와 네트워크, 사설 CA 를 쓰면 ca_file 설정을 확인하고 다시 실행하세요. 이유: %s", exc)
            return EXIT_UNREACHABLE
        print(token, flush=True)
        return EXIT_OK

    def _stored_token(self, host_id: str) -> str | None:
        """설정에 이미 있는 토큰이 이 서버용으로 유효하면 그 토큰."""
        if not self.cfg.token and not os.path.exists(self.cfg.token_file or ""):
            return None
        try:
            token = self.cfg.read_token()
        except ConfigError as exc:
            log.warning("저장된 토큰을 쓸 수 없어 새로 등록합니다. %s", exc)
            return None
        if belongs_to(host_id, self._connect(token)):
            return token
        log.warning("저장된 토큰은 이 서버에 쓸 수 없어 새로 등록합니다.")
        return None

    def _snapshot(self) -> Snapshot:
        snapshot = SnapshotOrchestrator(self.profile(), clock=self.clock).collect()
        for name, error in snapshot.errors.items():
            log.warning("수집기 실패(계속 진행): %s: %s", name, error)
        for name, reason in snapshot.warnings.items():
            log.warning("일부만 수집함(계속 진행): %s: %s", name, reason)
        return snapshot

    def _server_transport(self) -> SpoolingTransport:
        https = HttpsTransport(self._connect(self.cfg.read_token()))
        return SpoolingTransport(https, SqliteSpool(self.cfg.spool_path, self.cfg.spool_max_items))

    def _connect(self, token: str) -> ServerApi:
        self.mask.add(token)
        try:
            client = self.http or UrllibClient(self.cfg.ca_file, self.cfg.client_cert, self.cfg.client_key)
        except OSError as exc:  # ssl.SSLError 포함. 파일 이름이 없는 오류라 어느 설정인지 알려 준다
            raise ConfigError(f"인증서를 읽지 못했습니다. ca_file, client_cert, client_key 를 확인하세요: {exc}") from exc
        return ServerApi(self.cfg.server_url, token, client, self.cfg.timeout, self.clock)


def _exit_code(command: Callable[[], int]) -> int:
    """실패를 한 줄 로그와 종료 코드로 바꾼다. 예상하지 못한 예외의 역추적은 -v 로 본다."""
    try:
        return command()
    except ConfigError as exc:
        log.error("설정 오류: %s", exc)
        return EXIT_CONFIG
    except UnsupportedPlatformError as exc:
        log.error("%s", exc)
        return EXIT_UNSUPPORTED
    except TokenRejectedError as exc:
        log.error("서버가 수집 토큰을 거부했습니다. 등록을 다시 하세요. 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤, "
                  "서버 등록 화면의 설치 명령을 이 서버에서 다시 실행합니다. 이유: %s", exc)
        return EXIT_TOKEN
    except PermanentTransportError as exc:
        log.error("서버가 스냅샷을 거절했습니다: %s", exc)
        return EXIT_REJECTED
    except TransportError as exc:
        log.error("스냅샷을 보내지도 보관하지도 못했습니다: %s", exc)
        return EXIT_FAIL
    except Exception as exc:  # noqa: BLE001 - 식별자를 구하지 못함 등
        log.error("실패했습니다(%s: %s)", type(exc).__name__, exc, exc_info=log.isEnabledFor(logging.DEBUG))
        return EXIT_FAIL


def main(
    argv: Sequence[str] | None = None, *,
    fs: FileReader | None = None, runner: CommandRunner | None = None,
    scanner: DirectoryScanner | None = None, registry: RegistryReader | None = None, system: str | None = None,
    http: HttpClient | None = None, sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), env: Mapping[str, str] | None = None,
) -> int:
    """모든 외부 접근(파일·폴더·명령·레지스트리·HTTP·시계)을 주입할 수 있다(테스트용)."""
    args_in = list(sys.argv[1:] if argv is None else argv)
    if not args_in or args_in[0].startswith("-") and args_in[0] not in {"-h", "--help"}:
        args_in.insert(0, "collect")
    args = _parser().parse_args(args_in)
    mask = _start_logging(args.verbose)

    system = system or platform.system()
    fs, runner, scanner = fs or LocalFileReader(), runner or SubprocessRunner(), scanner or LocalDirectoryScanner()
    if registry is None and system.lower() == "windows":
        from swinventory.agent.runtime.registry import WinRegistryReader  # noqa: PLC0415
        registry = WinRegistryReader()

    def execute() -> int:
        cfg = AgentConfig.load(args.config, os.environ if env is None else env, {
            "server_url": args.server_url, "json_dir": args.json_dir, "spool_path": args.spool_path})
        agent = _Agent(cfg, lambda: detect_profile(fs=fs, runner=runner, scanner=scanner, registry=registry, system=system,
                                                   project_scan_roots=cfg.project_scan_roots), http, clock, mask)
        if args.command == "collect":
            return agent.collect(args.require_delivery)
        if args.command == "run":
            return agent.run(args.interval, args.max_runs, sleep)
        return {"print": agent.show, "flush": agent.flush, "enroll": agent.enroll}[args.command]()

    return _exit_code(execute)


if __name__ == "__main__":
    raise SystemExit(main())
