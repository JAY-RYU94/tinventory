import logging

import pytest

from swinventory.agent.masking import MaskingFormatter, TokenMask


@pytest.mark.parametrize(("text", "masked"), [
    ("token=abc123;", "token=***;"), ("abc123abc123", "******"),
    ("Authorization: Bearer other-token\r\nHost: inv", "Authorization: Bearer ***\r\nHost: inv"),
    ('{"authorization":"bearer  other"}', '{"authorization":"bearer  ***'),
    ("missing bearer token", "missing bearer token"), ("Bearer tokenized-secret", "Bearer ***"), ("평범한 문장", "평범한 문장"),
])
def test_known_tokens_and_bearer_values_are_hidden(text, masked):
    assert TokenMask("abc123")(text) == masked


def test_a_token_that_starts_with_another_token_is_hidden_whole():
    assert TokenMask("abc", "abc-long-secret")("abc-long-secret abc") == "*** ***"


def test_tracebacks_are_masked_too():
    mask = TokenMask()
    formatter = MaskingFormatter(mask, "%(levelname)s %(message)s")
    mask.add("secret-token")  # 토큰은 설정을 읽은 뒤에야 안다
    try:
        raise ValueError("Invalid header value b'Bearer secret-token'")
    except ValueError as exc:
        record = logging.LogRecord("n", logging.ERROR, "f", 1, "실패: %s", (exc,), (type(exc), exc, exc.__traceback__))
    text = formatter.format(record)
    assert text.startswith("ERROR 실패: Invalid header value") and "Traceback" in text and "secret-token" not in text
