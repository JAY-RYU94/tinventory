"""API·화면 서버 기동."""
from __future__ import annotations

import argparse

from swinventory.server.commands.base import OK, BaseCommand, CommandContext, CommandError
from swinventory.server.config import ServerConfig
from swinventory.server.logs import LEVELS


class ServeCommand(BaseCommand):
    name = "serve"
    help = "API·화면 서버 기동"

    def configure(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--host", help="기본 127.0.0.1 (SWINV_HOST). 컨테이너에서는 0.0.0.0")
        parser.add_argument("--port", type=int, help="기본 8000 (SWINV_PORT)")
        parser.add_argument("--ssl-certfile", help="TLS 인증서(PEM). 리버스 프록시 없이 직접 HTTPS 로 서빙할 때")
        parser.add_argument("--ssl-keyfile", help="TLS 개인키(PEM)")
        parser.add_argument("--log-level", default="info", choices=LEVELS, help="warning 이면 접근 로그를 남기지 않는다")

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        if bool(args.ssl_certfile) != bool(args.ssl_keyfile):
            raise CommandError("--ssl-certfile 과 --ssl-keyfile 은 함께 지정해야 한다")
        from swinventory.server.main import create_app_from_env  # noqa: PLC0415

        try:
            app = create_app_from_env(context.env)
        except SystemExit as exc:  # 인증 수단이 하나도 없거나 최초 관리자를 만들 수 없다: 기본 계정으로 기동하지 않는다
            raise CommandError(str(exc)) from None
        config = ServerConfig.from_env(context.env)
        # 프록시 뒤의 접속 주소는 앱이 SWINV_TRUSTED_PROXIES 로 정한다. uvicorn 의 해석을 켜 두면 127.0.0.1 을 늘 믿는다.
        # 로그의 형식(logs.py)과 접근 로그도 앱이 맡는다. uvicorn 의 접근 로그는 쿼리까지 적는다.
        # httptools 가 깔려 있으면 uvicorn 이 그것을 고르는데, 머리글의 길이를 제한하지 않는다.
        options = {"host": args.host or config.host, "port": args.port or config.port, "http": "h11",
                   "proxy_headers": False, "log_level": args.log_level, "log_config": None, "access_log": False}
        if args.ssl_certfile:
            options.update(ssl_certfile=args.ssl_certfile, ssl_keyfile=args.ssl_keyfile)
        try:
            context.run_server(app, **options)
        except OSError as exc:  # ssl.SSLError 도 OSError 다. uvicorn 은 어느 파일인지 알리지 않는다
            if not args.ssl_certfile:
                raise
            raise CommandError(f"TLS 인증서({args.ssl_certfile})와 개인키({args.ssl_keyfile})를 쓸 수 없습니다: {exc}. "
                               "경로와 PEM 형식, 두 파일이 서로 짝인지 확인하세요.") from None
        return OK
