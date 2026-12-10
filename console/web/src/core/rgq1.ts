/* 경고 화면 QR 글 RGQ1(C5) 해석과 확인값 계산 */
export interface Rgq1 {
  level: number;
  time: string;
  host: string;
  fam: number[]; // 1..9
  files: number;
  id: string;
  crcOk: boolean;
  actions: string[];
  contact: string;
}

/** CRC-16/CCITT-FALSE */
export function crc16(data: Uint8Array): number {
  let c = 0xffff;
  for (const b of data) {
    c ^= b << 8;
    for (let i = 0; i < 8; i++) c = (c & 0x8000 ? (c << 1) ^ 0x1021 : c << 1) & 0xffff;
  }
  return c;
}

const SHAPE = /^(RG1 L([0-3]) (\d{4}-\d\d-\d\d \d\d:\d\d) ([^\n]*)\nF:(\d{1,9}) N:(\d{1,10}) ID:([0-9A-Fa-f]{8})) C:([0-9A-Fa-f]{4})(?:\n([\s\S]*))?$/;

/** RGQ1 이 아니면 null. 확인값이 틀린 글도 해석해서 crcOk=false 로 돌려준다 */
export function parseRgq1(text: string): Rgq1 | null {
  const m = SHAPE.exec(text);
  if (!m) return null;
  const at = (i: number): string => m[i] ?? '';
  const rest = at(9).split('\n').map((s) => s.trim());
  return {
    level: Number(at(2)),
    time: at(3),
    host: at(4).trim(),
    fam: famDigits(at(5)),
    files: Number(at(6)),
    id: at(7).toUpperCase(),
    crcOk: crc16(new TextEncoder().encode(at(1))) === parseInt(at(8), 16),
    actions: rest.slice(0, 3).filter((s) => s !== ''),
    contact: rest[3] ?? '',
  };
}

/** "124" → [1, 2, 4] */
export function famDigits(s: string): number[] {
  return [...new Set(s)].map(Number).filter((n) => n >= 1 && n <= 9).sort((a, b) => a - b);
}

/** 연락처 줄에서 전화를 걸 수 있는 번호만 꺼낸다. text = 적힌 모양, tel = 걸 번호 */
export function phoneIn(contact: string): { text: string; tel: string } | null {
  for (const m of contact.matchAll(/\+?\d[\d\-.() ]*\d/g)) {
    const raw = m[0], num = raw.replace(/[^\d+]/g, ''), n = num.replace('+', '').length;
    if ((n >= 8 && n <= 15 && /^[+01]/.test(num)) || /^11[289]$/.test(num)) return { text: raw, tel: num };
  }
  return null;
}
