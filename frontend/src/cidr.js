// 서버(파이썬의 ipaddress)가 읽는 것과 같은 글자를 같은 대역으로 읽는다. 다르면 미리 보여 준 범위와 저장되는 대역이 어긋난다.
// 브라우저의 주소 해석기는 10.1 이나 010.0.0.1 도 받아들여 IPv4 에는 쓰지 않는다.
const compact = (text) => {
  const url = `http://[${text}]`;
  return /^[\da-f:.]+$/i.test(text) && URL.canParse(url) ? new URL(url).hostname.slice(1, -1) : null;
};

const IPV4 = {
  bits: 32,
  read(text) {
    const octets = text.split(".");
    if (octets.length !== 4 || !octets.every((octet) => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) < 256)) return null;
    return octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
  },
  write: (value) => [24n, 16n, 8n, 0n].map((shift) => (value >> shift) & 255n).join("."),
};
const IPV6 = {
  bits: 128,
  read(text) {
    const address = compact(text);
    if (!address) return null;
    const [head, tail] = address.split("::").map((part) => part.split(":").filter(Boolean));
    const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
    return BigInt(`0x${groups.map((group) => group.padStart(4, "0")).join("")}`);
  },
  write: (value) => compact(value.toString(16).padStart(32, "0").match(/.{4}/g).join(":")),
};

// 길이가 없으면 주소 하나다. 읽을 수 없으면 null.
export function cidrRange(text) {
  const [address, length, ...rest] = text.trim().split("/");
  const family = address.includes(":") ? IPV6 : IPV4;
  const value = family.read(address);
  const prefix = length === undefined ? family.bits : /^\d+$/.test(length) ? Number(length) : NaN;
  if (value === null || rest.length || !(prefix <= family.bits)) return null;
  const free = BigInt(family.bits - prefix);
  const first = (value >> free) << free;
  const [from, to] = [first, first | ((1n << free) - 1n)].map(family.write);
  return { cidr: `${from}/${prefix}`, range: from === to ? from : `${from} – ${to}` };
}
