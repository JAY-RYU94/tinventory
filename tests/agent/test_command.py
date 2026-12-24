import sys

import pytest

from swinventory.agent.runtime.command import CommandError, SubprocessRunner, run_checked


def test_commands_answer_in_the_same_language_on_every_server(monkeypatch):
    monkeypatch.setenv("LC_ALL", "ko_KR.UTF-8")
    monkeypatch.setenv("SWINV_TEST_MARKER", "kept")
    script = "import os; print(os.environ['LC_ALL'], os.environ['SWINV_TEST_MARKER'])"
    assert SubprocessRunner().run([sys.executable, "-c", script]).stdout.split() == ["C", "kept"]


def test_failed_command_reports_its_exit_code_and_message():
    with pytest.raises(CommandError, match="exited 3: broken"):
        run_checked(SubprocessRunner(), [sys.executable, "-c", "import sys; print('broken', file=sys.stderr); sys.exit(3)"])
