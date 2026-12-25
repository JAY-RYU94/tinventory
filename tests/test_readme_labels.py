"""README 의 상태 표에 적은 이름이 화면의 이름(labels.jsx)과 같은지 본다. 다르면 문서를 읽은 사람이 화면에서 그 상태를 찾지 못한다."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
LABELS = (ROOT / "frontend" / "src" / "labels.jsx").read_text(encoding="utf-8")


@pytest.mark.parametrize("heading,constant", [("분류", "PRODUCT_CATEGORIES"), ("승인 상태", "APPROVAL_STATUS"), ("판정", "IMPACT_STATUS")])
def test_state_tables_use_the_names_on_the_screen(heading, constant):
    rows = re.search(rf"^\| {heading} \| .*\n\|[-|]+\n((?:\| .*\n)+)", README, re.M)[1]
    documented = {row.split(" | ")[0].removeprefix("| ").split(" `")[0] for row in rows.splitlines()}
    entries = re.search(rf"^export const {constant} = {{\n(.*?)^}};", LABELS, re.M | re.S)[1]
    assert documented == set(re.findall(r'\w+: \[?"([^"]+)"', entries))
