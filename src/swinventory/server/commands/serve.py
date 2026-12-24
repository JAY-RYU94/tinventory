"""API·화면 서버 기동."""
from __future__ import annotations

import argparse

from swinventory.server.commands.base import OK, BaseCommand, CommandContext, CommandError
from swinventory.server.config import ServerConfig


class ServeCommand(BaseCommand):
    name = "serve"
    help = "API·화면 서버 기동"

    def configure(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--host", help="기본 127.0.0.1 (SWINV_HOST). 컨테이너에서는 0.0.0.0")
        parser.add_argument("--port", type=int, help="기본 8000 (SWINV_PORT)")
        parser.add_argument("--ssl-certfile", help="TLS 인증서(PEM). 리버스 프록시 없이 직접 HTTPS 로 서빙할 때")
        parser.add_argument("--ssl-keyfile", help="TLS 개인키(PEM)")
        parser.add_argument("--proxy-headers", action="store_true", help="리버스 프록시 뒤에서 X-Forwarded-* 를 신뢰")
        parser.add_argument("--log-level", default="info")

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        if bool(args.ssl_certfile) != bool(args.ssl_keyfile):
            raise CommandError("--ssl-certfile 과 --ssl-keyfile 은 함께 지정해야 한다")
        from swinventory.server.main import create_app_from_env  # noqa: PLC0415

        try:
            app = create_app_from_env(context.env)
        except SystemExit as exc:  # 인증 수단이 하나도 없다: 기본 계정으로 기동하지 않는다
            raise CommandError(str(exc)) from None
        config = ServerConfig.from_env(context.env)
        options = {"host": args.host or config.host, "port": args.port or config.port,
                   "proxy_headers": args.proxy_headers, "log_level": args.log_level}
        if args.ssl_certfile:
            options.update(ssl_certfile=args.ssl_certfile, ssl_keyfile=args.ssl_keyfile)
        context.run_server(app, **options)
        return OK
