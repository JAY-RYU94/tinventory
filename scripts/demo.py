#!/usr/bin/env python3
"""가상 데이터로 화면을 확인하는 서버를 이 컴퓨터에서만 연다(`make demo`).

실행할 때마다 새 임시 DB·암호화 키·비밀번호·토큰을 만들어 터미널에 보여 준다. 실제 환경의 SWINV_* 변수는 쓰지 않는다.
"""
from __future__ import annotations

import argparse
import os
import secrets
import signal
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from scripts.seed_demo import APPROVAL_ACCOUNTS, seed  # noqa: E402
from swinventory.server.cli import main as server_command  # noqa: E402

AGENT_DIR = ROOT / "dist" / "agents"


def demo_environment(directory: Path, read_token: str) -> dict[str, str]:
    """데모 서버에만 쓰는 환경변수. 바깥 환경의 서버 설정이 섞이지 않도록 통째로 새로 만든다."""
    return {
        "SWINV_DB_URL": f"sqlite:///{directory / 'inventory.db'}",
        "SWINV_SECRET_FILE": str(directory / "secret.key"),
        "SWINV_AGENT_DIR": str(AGENT_DIR),
        "SWINV_PUBLIC_URL": "https://inventory.example.com",    # 설치 명령은 https 주소로만 만든다. 등록 화면을 보여 주기 위한 예시다
        "SWINV_READ_TOKENS": read_token,
        "SWINV_STALE_AFTER_HOURS": "12",
    }


def main(argv: Sequence[str] | None = None, *, serve: Callable[..., int] = server_command) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="swinventory-demo.") as directory:      # 0700. 끝나면 지운다
        read_token = secrets.token_urlsafe(24)
        passwords = {name: secrets.token_urlsafe(18) for name in APPROVAL_ACCOUNTS}
        env = demo_environment(Path(directory), read_token)
        count = seed(env["SWINV_DB_URL"], datetime.now(timezone.utc), approval_passwords=passwords)
        print(f"가상 서버 {count}대를 만들었습니다. http://127.0.0.1:{args.port} 에서 로그인하세요.")
        print("  취약점 메뉴에서 CVE-0000- 검색 → 가상 취약점과 영향 소프트웨어·호스트 확인")
        for username, password in passwords.items():
            print(f"  {APPROVAL_ACCOUNTS[username]}: {username} / {password}")
        print(f"  조회 토큰: {read_token}", flush=True)
        return serve(["serve", "--host", "127.0.0.1", "--port", str(args.port)], env=env)


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))         # 예외로 끝나야 임시 폴더가 지워진다
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        pass
