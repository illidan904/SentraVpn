/**
 * Pure TypeScript ISO/IEC 18004 QR Code Generator (Byte Mode, Error Correction Level L, Versions 1-25).
 * Generates scannable local SVG QR matrices with zero external network calls so sensitive
 * WireGuard `.conf` keys, offline bridge bundles, and LAN bridge payloads never leave the device.
 */

// Error Correction Level L parameters for Versions 1..25:
// [totalCodewords, ecCodewordsPerBlock, group1Blocks, group1DataCw, group2Blocks, group2DataCw]
const VERSION_L_TABLE: ReadonlyArray<[number, number, number, number, number, number]> = [
  [0, 0, 0, 0, 0, 0], // placeholder v0
  [26, 7, 1, 19, 0, 0], // v1 (21x21)
  [44, 10, 1, 34, 0, 0], // v2 (25x25)
  [70, 15, 1, 55, 0, 0], // v3 (29x29)
  [100, 20, 1, 80, 0, 0], // v4 (33x33)
  [134, 26, 1, 108, 0, 0], // v5 (37x37)
  [172, 18, 2, 68, 0, 0], // v6 (41x41)
  [196, 20, 2, 78, 0, 0], // v7 (45x45)
  [242, 24, 2, 97, 0, 0], // v8 (49x49)
  [292, 30, 2, 116, 0, 0], // v9 (53x53)
  [346, 18, 2, 68, 2, 69], // v10 (57x57)
  [404, 20, 4, 81, 0, 0], // v11 (61x61)
  [466, 24, 2, 92, 2, 93], // v12 (65x65)
  [532, 26, 4, 107, 0, 0], // v13 (69x69)
  [581, 30, 3, 115, 1, 116], // v14 (73x73)
  [655, 22, 5, 87, 1, 88], // v15 (77x77)
  [733, 24, 5, 98, 1, 99], // v16 (81x81)
  [815, 28, 1, 107, 5, 108], // v17 (85x85)
  [901, 30, 5, 120, 1, 121], // v18 (89x89)
  [991, 28, 3, 113, 4, 114], // v19 (93x93)
  [1085, 28, 3, 107, 5, 108], // v20 (97x97)
  [1156, 28, 4, 116, 4, 117], // v21 (101x101)
  [1258, 28, 2, 111, 7, 112], // v22 (105x105)
  [1364, 30, 4, 121, 5, 122], // v23 (109x109)
  [1474, 30, 6, 117, 4, 118], // v24 (113x113)
  [1588, 26, 8, 106, 4, 107], // v25 (117x117)
];

const ALIGNMENT_POSITIONS: ReadonlyArray<ReadonlyArray<number>> = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
];

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function encodeFormatBits(ecLevelBits: number, maskPattern: number): number {
  const data = (ecLevelBits << 3) | (maskPattern & 7);
  let rem = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) {
      rem ^= poly << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function encodeVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >> i) & 1) {
      rem ^= poly << (i - 12);
    }
  }
  return (version << 12) | rem;
}

export interface QrMatrixResult {
  version: number;
  size: number;
  modules: boolean[][];
}

/**
 * Generates a scannable QR Code boolean matrix (`size x size`) for UTF-8 text.
 */
export function generateQrMatrix(text: string): QrMatrixResult {
  const bytes = new TextEncoder().encode(String(text || ''));
  let version = 1;
  let found = false;

  for (let v = 1; v < VERSION_L_TABLE.length; v++) {
    const [, , g1Blocks, g1Data, g2Blocks, g2Data] = VERSION_L_TABLE[v];
    const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
    const countBits = v <= 9 ? 8 : 16;
    const capacityBytes = Math.floor((totalDataCw * 8 - 4 - countBits) / 8);
    if (bytes.length <= capacityBytes) {
      version = v;
      found = true;
      break;
    }
  }

  if (!found) {
    version = VERSION_L_TABLE.length - 1;
  }

  const [, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = VERSION_L_TABLE[version];
  const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
  const countBits = version <= 9 ? 8 : 16;
  const maxBytes = Math.floor((totalDataCw * 8 - 4 - countBits) / 8);
  const payload = bytes.length > maxBytes ? bytes.slice(0, maxBytes) : bytes;

  // Build bit stream: Mode 0100 (Byte), length, payload, terminator, pad bytes
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  };

  pushBits(0b0100, 4);
  pushBits(payload.length, countBits);
  for (let i = 0; i < payload.length; i++) {
    pushBits(payload[i], 8);
  }
  const maxDataBits = totalDataCw * 8;
  const terminator = Math.min(4, maxDataBits - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(totalDataCw);
  let cwIdx = 0;
  for (let i = 0; i < bits.length && cwIdx < totalDataCw; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataCw[cwIdx++] = b;
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (cwIdx < totalDataCw) {
    dataCw[cwIdx++] = padBytes[padIdx++ & 1];
  }

  // Split into RS blocks & interleave
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = dataCw.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = dataCw.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
  }

  const finalCodewords: number[] = [];
  const maxDataLen = Math.max(g1Data, g2Data);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) finalCodewords.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) {
      finalCodewords.push(blk[i]);
    }
  }

  // Construct matrix
  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));

  const setFunc = (r: number, c: number, val: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = val;
      isFunction[r][c] = true;
    }
  };

  // Finder patterns + separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inInner));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Alignment patterns
  const align = ALIGNMENT_POSITIONS[version];
  for (const r of align) {
    for (const c of align) {
      if (isFunction[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(r + dr, c + dc, dark);
        }
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    if (!isFunction[6][i]) setFunc(6, i, i % 2 === 0);
    if (!isFunction[i][6]) setFunc(i, 6, i % 2 === 0);
  }

  // Dark module & reserve format info areas
  setFunc(size - 8, 8, true);
  for (let i = 0; i <= 8; i++) {
    if (!isFunction[8][i]) setFunc(8, i, false);
    if (!isFunction[i][8]) setFunc(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    if (!isFunction[8][size - 1 - i]) setFunc(8, size - 1 - i, false);
    if (!isFunction[size - 1 - i][8]) setFunc(size - 1 - i, 8, false);
  }

  // Version info for v >= 7
  if (version >= 7) {
    const vBits = encodeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place data bits with mask 0 ((r + c) % 2 === 0)
  const maskPattern = 0;
  let bitIndex = 0;
  const totalBits = finalCodewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunction[r][c]) continue;
        let dark = false;
        if (bitIndex < totalBits) {
          const cw = finalCodewords[bitIndex >> 3];
          dark = ((cw >> (7 - (bitIndex & 7))) & 1) === 1;
          bitIndex++;
        }
        if ((r + c) % 2 === 0) dark = !dark;
        modules[r][c] = dark;
      }
    }
    upward = !upward;
  }

  // Write Format Information (EC Level L = 0b01, mask 0)
  const fmt = encodeFormatBits(0b01, maskPattern);
  for (let i = 0; i <= 5; i++) setFunc(8, i, ((fmt >> (14 - i)) & 1) === 1);
  setFunc(8, 7, ((fmt >> 8) & 1) === 1);
  setFunc(8, 8, ((fmt >> 7) & 1) === 1);
  setFunc(7, 8, ((fmt >> 6) & 1) === 1);
  for (let i = 0; i <= 5; i++) setFunc(5 - i, 8, ((fmt >> (5 - i)) & 1) === 1);

  for (let i = 0; i < 7; i++) setFunc(size - 1 - i, 8, ((fmt >> (14 - i)) & 1) === 1);
  for (let i = 0; i < 8; i++) setFunc(8, size - 8 + i, ((fmt >> (7 - i)) & 1) === 1);

  return { version, size, modules };
}

/**
 * Converts a QR matrix into an optimized single-path SVG `d` string with quiet zone.
 */
export function buildQrSvgPath(matrix: QrMatrixResult, quietZone = 2): {
  viewBoxSize: number;
  pathD: string;
} {
  const { size, modules } = matrix;
  const viewBoxSize = size + quietZone * 2;
  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) {
        parts.push(`M${c + quietZone},${r + quietZone}h1v1h-1z`);
      }
    }
  }
  return { viewBoxSize, pathD: parts.join('') };
}
