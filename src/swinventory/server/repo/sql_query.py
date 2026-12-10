"""여러 목록 쿼리가 공유하는 문자열 검색."""

def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
