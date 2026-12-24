"""실제 uvicorn 을 스레드에서 띄운다. 연결을 끊는 시점과 본문이 들어오는 방식은 TestClient 로는 볼 수 없다."""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Iterator

import uvicorn


@contextmanager
def live_server(app, **options) -> Iterator[int]:
    """127.0.0.1 의 빈 포트에서 앱을 돌리고 그 포트를 준다. options 는 serve 명령이 uvicorn 에 넘기는 값과 같다."""
    server = uvicorn.Server(uvicorn.Config(app, **{"proxy_headers": False, "log_level": "warning", **options, "host": "127.0.0.1", "port": 0}))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline, "서버가 시작되지 않았다"
            time.sleep(0.01)
        yield server.servers[0].sockets[0].getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)
