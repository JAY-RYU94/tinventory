"""비밀번호 계산을 붙잡아 두고, 그동안 다른 요청을 보내는 도구."""
from __future__ import annotations

import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


class SlowKdf:
    """비밀번호 계산을 붙잡아 둔다. release 하면 붙잡힌 것과 이후의 계산이 모두 진행된다."""

    def __init__(self, monkeypatch, only: str | None = None):
        self._real, self._only = hashlib.pbkdf2_hmac, only
        self._open, self._entered, self._lock = threading.Event(), threading.Semaphore(0), threading.Lock()
        self.running = 0
        monkeypatch.setattr(hashlib, "pbkdf2_hmac", self._derive)

    def _derive(self, name, password, *args):
        if self._only is None or password == self._only.encode():
            with self._lock:
                self.running += 1
            self._entered.release()
            self._open.wait()
        return self._real(name, password, *args)

    def wait_until_started(self):
        assert self._entered.acquire(timeout=20), "계산이 시작되지 않았다"

    def release(self):
        self._open.set()


@contextmanager
def slow_kdf(monkeypatch, only: str | None = None):
    """붙잡아 둔 계산과, 요청을 뒤에서 보내는 함수. 시험이 실패해도 붙잡은 것을 풀고 끝난다."""
    kdf = SlowKdf(monkeypatch, only)
    with ThreadPoolExecutor(max_workers=60) as pool:
        try:
            yield kdf, pool.submit
        finally:
            kdf.release()
