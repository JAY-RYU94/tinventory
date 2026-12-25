"""화면에 그린 QR 코드를 읽는다(ISO/IEC 18004). 그리는 코드를 빌리지 않고 따로 읽어, 인증 앱이 읽을 수 있는 그림인지 확인한다."""
from __future__ import annotations

SIZE, QUIET = 49, 4                 # 버전 8 과 둘레의 빈 칸
BLOCKS, CORRECTION = (38, 38, 39, 39), 22    # 오류 정정 M: 블록마다 데이터와 오류 정정의 바이트 수
FINDERS = ((0, 0), (0, SIZE - 7), (SIZE - 7, 0))
ALIGNMENTS = ((6, 24), (24, 6), (24, 24), (24, 42), (42, 24), (42, 42))
MASKS = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3, lambda r, c: (r // 2 + c // 3) % 2,
         lambda r, c: r * c % 2 + r * c % 3, lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2)
READ_JS = """(svg) => {
  const path = svg.querySelector('path'), size = svg.viewBox.baseVal.width;
  const cells = Array.from({ length: size }, (_, y) => Array.from({ length: size }, (_, x) => Number(path.isPointInFill(new DOMPoint(x + .5, y + .5)))));
  return { cells, colors: [svg.querySelector('rect'), path].map((el) => getComputedStyle(el).fill) };
}"""


def _remainder(value: int, generator: int) -> int:
    """BCH 부호의 나머지. 0 이면 틀린 비트가 없다."""
    while value.bit_length() >= generator.bit_length():
        value ^= generator << value.bit_length() - generator.bit_length()
    return value


def _times(a: int, b: int) -> int:
    """GF(2^8) 의 곱셈(x^8 + x^4 + x^3 + x^2 + 1)."""
    product = 0
    while b:
        product ^= a * (b & 1)
        a = a << 1 ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return product


def _check_patterns(grid: list[list[int]]) -> None:
    for top, left in FINDERS:
        for r in range(7):
            for c in range(7):
                assert grid[top + r][left + c] == (max(abs(r - 3), abs(c - 3)) != 2), "모서리의 큰 사각형"
    for row, column in ALIGNMENTS:
        for r in range(-2, 3):
            for c in range(-2, 3):
                assert grid[row + r][column + c] == (max(abs(r), abs(c)) != 1), "작은 사각형"
    for i in range(8, SIZE - 8):
        assert grid[6][i] == grid[i][6] == (i % 2 == 0), "눈금"


def _reserved(r: int, c: int) -> bool:
    """내용이 아니라 무늬나 형식 정보가 놓이는 칸."""
    corner = (r < 9 and c < 9) or (r < 9 and c >= SIZE - 8) or (r >= SIZE - 8 and c < 9)
    version = (r < 6 and SIZE - 11 <= c < SIZE - 8) or (c < 6 and SIZE - 11 <= r < SIZE - 8)
    return corner or version or 6 in (r, c) or any(abs(r - y) <= 2 and abs(c - x) <= 2 for y, x in ALIGNMENTS)


def _mask_of(grid: list[list[int]]) -> int:
    along = [(8, c) for c in (0, 1, 2, 3, 4, 5, 7, 8)] + [(r, 8) for r in (7, 5, 4, 3, 2, 1, 0)]
    apart = [(r, 8) for r in range(SIZE - 1, SIZE - 8, -1)] + [(8, c) for c in range(SIZE - 8, SIZE)]
    first, second = (int("".join(str(grid[r][c]) for r, c in cells), 2) ^ 0x5412 for cells in (along, apart))
    assert first == second and _remainder(first, 0x537) == 0, "형식 정보"
    assert first >> 13 == 0, "오류 정정 M"
    across = int("".join(str(grid[5 - i // 3][SIZE - 9 - i % 3]) for i in range(18)), 2)
    down = int("".join(str(grid[SIZE - 9 - i % 3][5 - i // 3]) for i in range(18)), 2)
    assert across == down and across >> 12 == 8 and _remainder(across, 0x1F25) == 0, "버전 정보"
    return first >> 10 & 7


def _codewords(grid: list[list[int]]) -> bytes:
    mask, bits, up = MASKS[_mask_of(grid)], [], True
    for right in [*range(SIZE - 1, 6, -2), *range(5, 0, -2)]:
        for r in range(SIZE - 1, -1, -1) if up else range(SIZE):
            bits += [grid[r][c] ^ (mask(r, c) == 0) for c in (right, right - 1) if not _reserved(r, c)]
        up = not up
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8))


def _data(codewords: bytes) -> bytes:
    """섞어 놓은 블록을 풀고, 틀린 바이트가 없는지 확인한 데이터."""
    assert len(codewords) == sum(BLOCKS) + CORRECTION * len(BLOCKS)
    blocks: list[bytearray] = [bytearray() for _ in BLOCKS]
    order = [b for i in range(max(BLOCKS)) for b, length in enumerate(BLOCKS) if i < length] + [*range(len(BLOCKS))] * CORRECTION
    for b, codeword in zip(order, codewords, strict=True):
        blocks[b].append(codeword)
    for block in blocks:
        root = 1
        for _ in range(CORRECTION):
            syndrome = 0
            for codeword in block:
                syndrome = _times(syndrome, root) ^ codeword
            assert syndrome == 0, "오류 정정"
            root = _times(root, 2)
    return b"".join(bytes(block[:length]) for block, length in zip(blocks, BLOCKS))


def read_qr(svg) -> str:
    """svg 요소(locator)에 그린 QR 코드의 글자."""
    drawn = svg.evaluate(READ_JS)
    cells = drawn["cells"]
    assert drawn["colors"] == ["rgb(255, 255, 255)", "rgb(0, 0, 0)"], "뒤집힌 색을 읽지 못하는 앱이 있다"
    assert len(cells) == SIZE + 2 * QUIET
    inside = range(QUIET, QUIET + SIZE)
    assert not any(cell for r, row in enumerate(cells) for c, cell in enumerate(row) if r not in inside or c not in inside), "둘레의 빈 칸"
    grid = [row[QUIET:QUIET + SIZE] for row in cells[QUIET:QUIET + SIZE]]
    _check_patterns(grid)
    bits = "".join(f"{byte:08b}" for byte in _data(_codewords(grid)))
    assert bits[:4] == "0100", "바이트 모드"
    length = int(bits[4:12], 2)
    return bytes(int(bits[i:i + 8], 2) for i in range(12, 12 + length * 8, 8)).decode()
