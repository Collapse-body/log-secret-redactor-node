// Fastest Log Secret Redactor: mask API keys, emails and card
// numbers in a raw log, byte for byte outside the replacements.
// The three passes run in the bounty's exact order (keys, then
// emails, then cards), each on the previous pass's output, and
// each pass reproduces its JavaScript regular expression's
// leftmost, greedy matching on raw bytes: non-ASCII bytes never
// take part in a match, and word boundaries follow the ASCII
// definition the patterns use.
// Entry code written by Gemini Neon (gemini-4-neon, high).
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const KEY_CHAR = new Uint8Array(256);
const LOCAL_CHAR = new Uint8Array(256);
const DOMAIN_CHAR = new Uint8Array(256);
const ALPHA_CHAR = new Uint8Array(256);
const WORD_CHAR = new Uint8Array(256);

for (let c = 48; c <= 57; c++) {
  KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = WORD_CHAR[c] = 1;
}
for (let c = 65; c <= 90; c++) {
  KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = ALPHA_CHAR[c] = WORD_CHAR[c] = 1;
}
for (let c = 97; c <= 122; c++) {
  KEY_CHAR[c] = LOCAL_CHAR[c] = DOMAIN_CHAR[c] = ALPHA_CHAR[c] = WORD_CHAR[c] = 1;
}
KEY_CHAR[95] = LOCAL_CHAR[95] = WORD_CHAR[95] = 1;
KEY_CHAR[45] = LOCAL_CHAR[45] = DOMAIN_CHAR[45] = 1;
LOCAL_CHAR[46] = DOMAIN_CHAR[46] = 1;
LOCAL_CHAR[37] = LOCAL_CHAR[43] = 1;

const K_UNDERSCORE = Buffer.from('k_');

function pass1(buf) {
  const len = buf.length;
  if (len < 15) return buf;
  let out = null;
  let outPos = 0;
  let copyFrom = 0;
  let scanPos = 1;
  while (scanPos + 14 <= len) {
    const kPos = buf.indexOf(K_UNDERSCORE, scanPos);
    if (kPos === -1 || kPos + 14 > len) break;
    const prev = buf[kPos - 1];
    let start = -1;
    if (prev === 115 || prev === 112) {
      start = kPos - 1;
    } else if (prev === 102 && kPos >= copyFrom + 2 && buf[kPos - 2] === 109) {
      start = kPos - 2;
    }
    if (start === -1) {
      scanPos = kPos + 2;
      continue;
    }
    let end = kPos + 2;
    while (end < len && KEY_CHAR[buf[end]]) end++;
    if (end - (kPos + 2) >= 12) {
      if (out === null) out = Buffer.allocUnsafe(len);
      if (start > copyFrom) {
        outPos += buf.copy(out, outPos, copyFrom, start);
      }
      out[outPos++] = 91;
      out[outPos++] = 75;
      out[outPos++] = 69;
      out[outPos++] = 89;
      out[outPos++] = 93;
      copyFrom = end;
      scanPos = end + 1;
    } else {
      scanPos = end + 2;
    }
  }
  if (out === null) return buf;
  if (copyFrom < len) {
    outPos += buf.copy(out, outPos, copyFrom, len);
  }
  return out.subarray(0, outPos);
}

function pass2(buf) {
  const len = buf.length;
  if (len < 6) return buf;
  let out = null;
  let outPos = 0;
  let copyFrom = 0;
  let scanPos = 1;
  while (scanPos + 5 <= len) {
    const atPos = buf.indexOf(64, scanPos);
    if (atPos === -1 || atPos + 5 > len) break;
    let localStart = atPos;
    while (localStart > copyFrom && LOCAL_CHAR[buf[localStart - 1]]) {
      localStart--;
    }
    if (localStart === atPos) {
      scanPos = atPos + 1;
      continue;
    }
    const dStart = atPos + 1;
    let i = dStart;
    let lastValidDot = -1;
    while (i < len && DOMAIN_CHAR[buf[i]]) {
      if (
        buf[i] === 46 &&
        i > dStart &&
        i + 2 < len &&
        ALPHA_CHAR[buf[i + 1]] &&
        ALPHA_CHAR[buf[i + 2]]
      ) {
        lastValidDot = i;
      }
      i++;
    }
    if (lastValidDot !== -1) {
      let matchEnd = lastValidDot + 3;
      while (matchEnd < i && ALPHA_CHAR[buf[matchEnd]]) matchEnd++;
      if (out === null) out = Buffer.allocUnsafe(len + ((len / 6) | 0) + 8);
      if (localStart > copyFrom) {
        outPos += buf.copy(out, outPos, copyFrom, localStart);
      }
      out[outPos++] = 91;
      out[outPos++] = 69;
      out[outPos++] = 77;
      out[outPos++] = 65;
      out[outPos++] = 73;
      out[outPos++] = 76;
      out[outPos++] = 93;
      copyFrom = matchEnd;
      scanPos = matchEnd + 1;
    } else {
      scanPos = i;
    }
  }
  if (out === null) return buf;
  if (copyFrom < len) {
    outPos += buf.copy(out, outPos, copyFrom, len);
  }
  return out.subarray(0, outPos);
}

function matchCard(buf, len, s) {
  let p = s;
  for (let g = 0; g < 3; g++) {
    if (p + 4 >= len) return -1;
    if (
      ((buf[p] - 48) >>> 0) > 9 ||
      ((buf[p + 1] - 48) >>> 0) > 9 ||
      ((buf[p + 2] - 48) >>> 0) > 9 ||
      ((buf[p + 3] - 48) >>> 0) > 9
    ) {
      return -1;
    }
    p += 4;
    const sep = buf[p];
    if (sep === 45 || sep === 32) p++;
  }
  if (p + 4 > len) return -1;
  if (
    ((buf[p] - 48) >>> 0) > 9 ||
    ((buf[p + 1] - 48) >>> 0) > 9 ||
    ((buf[p + 2] - 48) >>> 0) > 9 ||
    ((buf[p + 3] - 48) >>> 0) > 9
  ) {
    return -1;
  }
  p += 4;
  if (p < len && WORD_CHAR[buf[p]]) return -1;
  return p;
}

function pass3(buf) {
  const len = buf.length;
  if (len < 16) return buf;
  let out = null;
  let outPos = 0;
  let copyFrom = 0;
  let startMin = 0;
  const maxStartLimit = len - 16;
  while (startMin <= maxStartLimit) {
    const p = startMin + 15;
    const b = buf[p];
    if (((b - 48) >>> 0) > 9) {
      if (
        (b !== 45 && b !== 32) ||
        p + 4 >= len ||
        ((buf[p - 1] - 48) >>> 0) > 9 ||
        ((buf[p + 1] - 48) >>> 0) > 9
      ) {
        startMin = p + 1;
        continue;
      }
    }
    let runStart = p;
    while (runStart > startMin) {
      const c = buf[runStart - 1];
      if (((c - 48) >>> 0) <= 9 || c === 45 || c === 32) {
        runStart--;
      } else {
        break;
      }
    }
    const maxS = p < maxStartLimit ? p : maxStartLimit;
    let matchStart = -1;
    let matchedEnd = -1;
    for (let s = runStart; s <= maxS; s++) {
      if (((buf[s] - 48) >>> 0) > 9) continue;
      if (s > 0 && WORD_CHAR[buf[s - 1]]) continue;
      const end = matchCard(buf, len, s);
      if (end !== -1) {
        matchStart = s;
        matchedEnd = end;
        break;
      }
    }
    if (matchedEnd !== -1) {
      if (out === null) out = Buffer.allocUnsafe(len);
      if (matchStart > copyFrom) {
        outPos += buf.copy(out, outPos, copyFrom, matchStart);
      }
      out[outPos++] = 91;
      out[outPos++] = 67;
      out[outPos++] = 65;
      out[outPos++] = 82;
      out[outPos++] = 68;
      out[outPos++] = 93;
      copyFrom = matchedEnd;
      startMin = matchedEnd;
    } else {
      startMin = p + 1;
    }
  }
  if (out === null) return buf;
  if (copyFrom < len) {
    outPos += buf.copy(out, outPos, copyFrom, len);
  }
  return out.subarray(0, outPos);
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const inFiles = readdirSync(inputDir).filter((f) => f.endsWith('.in'));
if (inFiles.length !== 1) {
  throw new Error(`Expected exactly 1 .in file in ${inputDir}, found ${inFiles.length}`);
}

const inFile = inFiles[0];
const outFile = inFile.slice(0, -3) + '.out';

let data = readFileSync(join(inputDir, inFile));
data = pass1(data);
data = pass2(data);
data = pass3(data);

mkdirSync(outputDir, { recursive: true });
writeFileSync(join(outputDir, outFile), data);
