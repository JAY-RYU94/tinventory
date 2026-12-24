// 인증 앱으로 키를 옮기는 QR 코드(ISO/IEC 18004). 키를 외부 서비스에 보내지 않으려고 화면 안에서 그린다.
// 담는 주소는 사용자 ID 만큼만 길어지므로, 가장 긴 ID(64자)도 들어가는 버전 8·오류 정정 M·바이트 모드 하나만 만든다.
const SIZE = 49;
const DATA_BLOCKS = [38, 38, 39, 39]; // 블록마다 담는 데이터의 바이트 수
const CORRECTION = 22; // 블록마다 붙는 오류 정정의 바이트 수
const CAPACITY = 154; // DATA_BLOCKS 의 합
const ALIGNMENT = [[6, 24], [24, 6], [24, 24], [24, 42], [42, 24], [42, 42]]; // 작은 사각형의 가운데 [행, 열]
const FORMAT = 0x5412; // 오류 정정 M, 마스크 0. 읽는 쪽은 여기서 마스크를 알게 되므로 어느 것을 골라도 된다
const VERSION = 0x085bc;
const QUIET = 4; // 둘레의 빈 칸

// 오류 정정이 쓰는 유한체 GF(2^8) 의 곱셈
const EXP = [];
const LOG = [];
for (let power = 0, value = 1; power < 255; power++) {
  EXP[power] = value;
  LOG[value] = power;
  value = (value << 1) ^ (value & 0x80 ? 0x11d : 0);
}
const multiply = (a, b) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);

// 근이 α^0 … α^21 인 다항식. 높은 차수부터 적고, 늘 1 인 첫 계수는 뺀다.
let generator = [1];
for (let power = 0; power < CORRECTION; power++) {
  generator = [...generator, 0].map((coefficient, i) => coefficient ^ multiply(generator[i - 1], EXP[power]));
}
generator.shift();

function correctionOf(block) {
  const rest = Array(CORRECTION).fill(0);
  for (const byte of block) {
    const factor = byte ^ rest.shift();
    rest.push(0);
    generator.forEach((coefficient, i) => { rest[i] ^= multiply(coefficient, factor); });
  }
  return rest;
}

// 심벌에 놓는 순서의 비트열. 너무 길면 null.
function bitsOf(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const hex = (byte) => byte.toString(16).padStart(2, "0");
  // 바이트 모드(4비트) + 길이(8비트) + 내용 + 끝(4비트)
  const data = `4${hex(bytes.length)}${bytes.map(hex).join("")}0`.match(/../g).map((pair) => parseInt(pair, 16));
  if (data.length > CAPACITY) return null;
  while (data.length < CAPACITY) data.push(0xec, 0x11);
  data.length = CAPACITY;
  let start = 0;
  const blocks = DATA_BLOCKS.map((length) => data.slice(start, start += length));
  const interleave = (rows) => rows.at(-1).flatMap((_, i) => rows.filter((row) => i < row.length).map((row) => row[i]));
  return [...interleave(blocks), ...interleave(blocks.map(correctionOf))].map((byte) => byte.toString(2).padStart(8, "0")).join("");
}

// 검은 칸이 true 인 정사각형. [행][열]
function modulesOf(text) {
  const bits = bitsOf(text);
  if (!bits) return null;
  const grid = Array.from({ length: SIZE }, () => Array(SIZE));
  const set = (row, column, dark) => { if (grid[row] && column >= 0 && column < SIZE) grid[row][column] = dark; };
  const square = (row, column, radius, isDark) => {
    for (let dy = -radius; dy <= radius; dy++) {
      for (let dx = -radius; dx <= radius; dx++) set(row + dy, column + dx, isDark(Math.max(Math.abs(dy), Math.abs(dx))));
    }
  };
  for (let i = 0; i < SIZE; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [row, column] of ALIGNMENT) square(row, column, 2, (distance) => distance !== 1);
  for (const [row, column] of [[3, 3], [3, SIZE - 4], [SIZE - 4, 3]]) square(row, column, 4, (distance) => distance !== 2 && distance !== 4);
  for (let i = 0; i < 15; i++) {
    const dark = (FORMAT >> i & 1) === 1;
    set(i < 6 ? i : i < 8 ? i + 1 : SIZE - 15 + i, 8, dark);
    set(8, i < 8 ? SIZE - 1 - i : i === 8 ? 7 : 14 - i, dark);
  }
  set(SIZE - 8, 8, true);
  for (let i = 0; i < 18; i++) {
    const dark = (VERSION >> i & 1) === 1;
    set(Math.floor(i / 3), SIZE - 11 + i % 3, dark);
    set(SIZE - 11 + i % 3, Math.floor(i / 3), dark);
  }
  // 남은 칸을 오른쪽 아래부터 두 열씩, 위아래로 오가며 채운다. 6번 열은 눈금이라 건너뛴다.
  let next = 0;
  for (let right = SIZE - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let step = 0; step < SIZE; step++) {
      const row = up ? SIZE - 1 - step : step;
      for (const column of [right, right - 1]) {
        if (grid[row][column] === undefined) grid[row][column] = (bits[next++] === "1") !== ((row + column) % 2 === 0);
      }
    }
  }
  return grid;
}

// 어두운 화면에서도 흰 바탕에 검은 칸으로 그린다. 뒤집힌 색을 읽지 못하는 앱이 있다.
export function QrCode({ text, label }) {
  const modules = modulesOf(text);
  if (!modules) return null;
  const width = SIZE + QUIET * 2;
  const dark = modules.flatMap((cells, row) => cells.flatMap((cell, column) => cell ? `M${column + QUIET} ${row + QUIET}h1v1h-1z` : [])).join("");
  return <svg className="qr-code" role="img" aria-label={label} viewBox={`0 0 ${width} ${width}`} shapeRendering="crispEdges">
    <rect width={width} height={width} fill="#fff" /><path d={dark} fill="#000" />
  </svg>;
}
