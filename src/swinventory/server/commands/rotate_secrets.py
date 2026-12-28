"""암호화 키를 바꾼 뒤 저장된 비밀을 새 키로 옮긴다."""
from __future__ import annotations

import argparse
import json
import sys

from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.accounts.tokens import TokenRegistry
from swinventory.server.commands.base import FAILED, OK, BaseCommand, CommandContext, CommandError
from swinventory.server.config import ServerConfig
from swinventory.server.rotation import SecretRotation
from swinventory.server.secrets import SecretBox, SecretError


class RotateSecretsCommand(BaseCommand):
    name = "rotate-secrets"
    help = "저장된 비밀과 암호화한 DB 자료를 지금 암호화 키로 다시 암호화한다. 여러 번 실행해도 된다"

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        ServerConfig.from_env(context.env)
        try:
            box = SecretBox.from_env(context.env, create=False)
        except SecretError as exc:
            raise CommandError(str(exc)) from None
        repo = context.open_repo()
        result = SecretRotation(repo, context.now, box).run()
        tokens = TokenRegistry(repo, context.now, SigningKeys(context.env, lambda: box))
        waiting = sum(tokens.needs_previous_key(token) for token in repo.list_tokens())
        print(json.dumps({"reencrypted": result.reencrypted, "unreadable": len(result.unreadable), "previous_key_tokens": waiting}))
        if waiting:
            print(f"이전 키로 서명한 토큰이 {waiting}개 있습니다. 이전 키를 설정에서 지우면 이 토큰을 쓰는 서버와 연동이 끊깁니다. "
                  "그 전에 토큰을 회수하고 다시 등록하거나 새로 발급하세요.", file=sys.stderr)
        if result.unreadable:
            print(f"지금 키와 이전 키로 읽지 못한 값은 그대로 두었습니다: {', '.join(dict.fromkeys(result.unreadable))}. "
                  "그 값을 저장할 때 쓰던 키를 SWINV_SECRET_KEY_PREVIOUS 에 적고 다시 실행하세요. "
                  "그 키가 없으면 AI 연결 설정과 다중 인증은 화면에서 새로 등록합니다. 표.열 로 적힌 값은 화면에서 고칠 수 없고 "
                  "그 값이 든 화면은 열리지 않으므로, 그 키를 찾거나 DB 백업에서 되살려야 합니다.", file=sys.stderr)
            return FAILED
        return OK
