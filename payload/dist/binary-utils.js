'use strict';
/**
 * Shared low-level binary helpers for 哈基米.app region unlock engines
 * (Mach-O / ELF64 Go .gopclntab scanning and adaptive ARM64 ValidateAndOnboardAccount branch analysis).
 */

const crypto = require('crypto');

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function signExtend(val, bits) {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function readCString(buf, start, maxLen = 2048) {
  if (start < 0 || start >= buf.length) return '';
  let end = buf.indexOf(0, start);
  if (end < 0 || end - start > maxLen) {
    end = Math.min(buf.length, start + maxLen);
  }
  return buf.subarray(start, end).toString('utf8');
}

function decodeArm64BneTarget(word, instrOffset) {
  if (((word & 0xff00001f) >>> 0) !== 0x54000001) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64CondBranchTarget(word, instrOffset) {
  if (((word & 0xff000010) >>> 0) !== 0x54000000) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64UncondBranchTarget(word, instrOffset) {
  if (((word & 0xfc000000) >>> 0) !== 0x14000000) return null;
  const imm26 = signExtend(word & 0x03ffffff, 26);
  return instrOffset + imm26 * 4;
}

/**
 * Scan Go .gopclntab (Go 1.18+ 0xFFFFFFF0 / Go 1.20+ 0xFFFFFFF1) for target function suffixes.
 * @param {Buffer} buf
 * @param {string[]} targetSuffixes
 * @param {{ minLC?: number, maxNfunc?: number, resolveBase?: (pclnOff: number, textStart: number) => { goTextOff: number, goTextVA?: number, source?: string } }} [options]
 */
function scanGopclntabBySuffix(buf, targetSuffixes, options = {}) {
  const minLC = options.minLC ?? 0x04;
  const maxNfunc = options.maxNfunc ?? 500000;
  const suffixes = Array.isArray(targetSuffixes) ? targetSuffixes : [targetSuffixes];
  const magics = [
    Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
    Buffer.from([0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
  ];

  let foundPcln = false;
  for (const pat of magics) {
    let pos = 0;
    while (pos >= 0 && pos < buf.length) {
      const i = buf.indexOf(pat, pos);
      if (i < 0) break;
      pos = i + 4;
      if (i + 72 > buf.length) continue;

      const nfunc = Number(buf.readBigUInt64LE(i + 8));
      const textStart = Number(buf.readBigUInt64LE(i + 24));
      const fnOff = Number(buf.readBigUInt64LE(i + 32));
      const pclnOff = Number(buf.readBigUInt64LE(i + 64));

      if (!(nfunc >= 1 && nfunc < maxNfunc)) continue;
      const functab = i + pclnOff;
      const fnname = i + fnOff;
      if (pclnOff <= 0 || fnOff <= 0 || functab + (nfunc + 1) * 8 > buf.length || fnname >= buf.length) {
        continue;
      }

      foundPcln = true;
      const base =
        typeof options.resolveBase === 'function'
          ? options.resolveBase(i, textStart)
          : { goTextOff: options.textOff || 0, goTextVA: options.textVA || 0, source: 'explicit' };
      const found = Object.create(null);
      let foundCount = 0;

      for (let k = 0; k < nfunc; k++) {
        const entryOff = buf.readUInt32LE(functab + k * 8);
        const funcOff = buf.readUInt32LE(functab + k * 8 + 4);
        const fo = functab + funcOff;
        if (fo + 8 > buf.length) continue;
        const nameOff = buf.readInt32LE(fo + 4);
        if (nameOff < 0 || fnname + nameOff >= buf.length) continue;
        const name = readCString(buf, fnname + nameOff);

        for (const suf of suffixes) {
          if (
            !found[suf] &&
            (name === suf || name.endsWith('/' + suf) || name.endsWith('.' + suf))
          ) {
            const nextEntryOff = buf.readUInt32LE(functab + (k + 1) * 8);
            const size = nextEntryOff > entryOff ? nextEntryOff - entryOff : 0;
            found[suf] = {
              name,
              entryOff,
              nextEntryOff,
              size,
              fnStart: base.goTextOff + entryOff,
              fnEnd: base.goTextOff + nextEntryOff,
              fnVA: (base.goTextVA || 0) + entryOff,
            };
            foundCount++;
          }
        }
        if (foundCount >= suffixes.length) break;
      }

      return {
        foundPcln: true,
        pclnOff: i,
        nfunc,
        goTextVA: base.goTextVA || 0,
        goTextOff: base.goTextOff,
        goTextSource: base.source || 'explicit',
        funcs: found,
      };
    }
  }

  return { foundPcln, funcs: Object.create(null) };
}

/**
 * Shared adaptive ARM64 instruction-pattern analyzer for authclient.ValidateAndOnboardAccount.
 * Distinguishes allowedTiers (BREAK_ONLY) vs ineligibleTiers (HAS_MATCH_BODY) loops across
 * both macOS Mach-O ARM64 and Linux ELF64 ARM64 binaries.
 */
function analyzeArm64RegionInRange(buf, fnStart, fnEnd, fnName) {
  let hasFreeTieConst = false;
  for (let p = fnStart; p <= fnEnd - 4; p += 4) {
    const w = buf.readUInt32LE(p);
    if (((w & 0x7fffffe0) >>> 0) === 0x528e4cc0) {
      hasFreeTieConst = true;
      break;
    }
  }

  const candidates = [];
  for (let p = fnStart; p <= fnEnd - 20; p += 4) {
    const w0 = buf.readUInt32LE(p);
    // cmp xN/wN, #9 (length of "free-tier")
    if (((w0 & 0x7ffffc1f) >>> 0) !== 0x7100241f) continue;

    const w1 = buf.readUInt32LE(p + 4);
    let T = decodeArm64BneTarget(w1, p + 4);
    let state = null;
    if (T !== null) {
      state = 'unpatched';
    } else {
      T = decodeArm64UncondBranchTarget(w1, p + 4);
      if (T !== null) state = 'patched';
    }
    if (T === null || T < fnStart || T >= p) continue;

    // Locate stage-3 tail check: cmp wM/xM, #0x72 ('r') ; b.ne T within [p+8, p+0x48)
    let tailEnd = null;
    let interBneCount = 0;
    const searchLimit = Math.min(fnEnd - 8, p + 0x48);
    for (let q = p + 8; q <= searchLimit; q += 4) {
      const wq0 = buf.readUInt32LE(q);
      const wq1 = buf.readUInt32LE(q + 4);
      if (((wq0 & 0x7ffffc1f) >>> 0) === 0x7101c81f) {
        const qt = decodeArm64BneTarget(wq1, q + 4);
        if (qt === T) {
          tailEnd = q + 8;
          break;
        }
      }
      if (decodeArm64BneTarget(wq0, q) === T) {
        interBneCount++;
      }
    }
    if (tailEnd === null || interBneCount < 1) continue;

    // Inspect loop-exit branches inside [T, min(p, T + 0x30))
    const loopExits = [];
    const loopScanEnd = Math.min(p, T + 0x30);
    for (let r = T; r < loopScanEnd; r += 4) {
      const wr = buf.readUInt32LE(r);
      const dest = decodeArm64CondBranchTarget(wr, r);
      if (dest !== null && dest >= tailEnd) {
        loopExits.push({ offset: r, dest });
      }
    }
    if (loopExits.length === 0) continue;

    const hasMatchBody = loopExits.some((e) => e.dest > tailEnd);
    const isBreakOnly = loopExits.every((e) => e.dest === tailEnd);
    candidates.push({ p, w0, w1, T, tailEnd, state, loopExits, hasMatchBody, isBreakOnly });
  }

  const ineligible = candidates.filter((c) => c.hasMatchBody);
  const allowed = candidates.filter((c) => c.isBreakOnly && !c.hasMatchBody);

  if (ineligible.length === 0) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      fnName,
      fnStart,
      fnEnd,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      error: `在 ${fnName} 中未找到 free-tier 地区限制分支，新版反重力可能已移除或重构该逻辑`,
    };
  }

  if (ineligible.length > 1) {
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName,
      fnStart,
      fnEnd,
      error: `在 ValidateAndOnboardAccount 中命中 ${ineligible.length} 处候选分支，为安全起见停止处理`,
    };
  }

  if (allowed.some((c) => c.state !== 'unpatched')) {
    return {
      ok: false,
      status: 'corrupted_allowed_tiers',
      code: 'ALLOWED_TIERS_MODIFIED',
      fnName,
      error: '检测到 allowedTiers 循环被意外修改',
    };
  }

  const hit = ineligible[0];
  const branchOffset = hit.p + 4;
  const off26 = (hit.T - branchOffset) / 4;
  if (!Number.isInteger(off26) || off26 < -(1 << 25) || off26 >= (1 << 25)) {
    return {
      ok: false,
      status: 'out_of_range',
      code: 'BRANCH_OUT_OF_RANGE',
      fnName,
      error: '地区解锁跳转分支距离超出 ARM64 b 指令范围',
    };
  }

  const patchedWord = (0x14000000 | (off26 & 0x03ffffff)) >>> 0;
  const patchedBytes = Buffer.alloc(4);
  patchedBytes.writeUInt32LE(patchedWord, 0);

  return {
    ok: true,
    arch: 'arm64',
    status: hit.state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: hit.p,
    branchOffset,
    branchLength: 4,
    relOffsetInFn: hit.p - fnStart,
    targetOffset: hit.T,
    currentWord: hit.w1 >>> 0,
    patchedWord,
    currentBytes: Buffer.from(buf.subarray(branchOffset, branchOffset + 4)),
    patchedBytes,
    allowedTiersCount: allowed.length,
    hasFreeTieConst,
  };
}

// ============================================================================
// PE32+ (Windows x86-64) Go .pclntab scanning & region-unlock branch analysis
// ============================================================================

const PE_MACHINE_AMD64 = 0x8664;
const PE_MACHINE_ARM64 = 0xaa64;
const FREE_TIE_BYTES = Buffer.from('667265652d746965', 'hex'); // "free-tie"

/**
 * Parse PE32+ (64-bit) headers and locate the .text code section.
 * @param {Buffer} buf
 */
function parsePe64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 0x40) {
    throw new Error('目标文件过小，非有效 PE 可执行文件');
  }
  if (buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw new Error('非 PE (MZ) 可执行文件');
  }
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff < 0x40 || peOff + 24 > buf.length || buf.readUInt32LE(peOff) !== 0x00004550) {
    throw new Error('PE 头签名无效');
  }
  const coff = peOff + 4;
  const machine = buf.readUInt16LE(coff);
  const numSections = buf.readUInt16LE(coff + 2);
  const sizeOfOptionalHeader = buf.readUInt16LE(coff + 16);
  const optOff = coff + 20;
  if (optOff + 32 > buf.length) {
    throw new Error('PE Optional Header 超出文件边界');
  }
  const optMagic = buf.readUInt16LE(optOff);
  if (optMagic !== 0x20b) {
    throw new Error(`仅支持 PE32+ (64-bit) 可执行文件 (magic=0x${optMagic.toString(16)})`);
  }
  const imageBase = Number(buf.readBigUInt64LE(optOff + 24));
  const arch = machine === PE_MACHINE_AMD64 ? 'x86-64' : machine === PE_MACHINE_ARM64 ? 'arm64' : null;
  if (!arch) {
    throw new Error(`不支持的 PE 架构 machine=0x${machine.toString(16)}`);
  }

  const secOff = optOff + sizeOfOptionalHeader;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const off = secOff + i * 40;
    if (off + 40 > buf.length) break;
    const rawSize = buf.readUInt32LE(off + 16);
    const rawPtr = buf.readUInt32LE(off + 20);
    sections.push({
      name: buf.subarray(off, off + 8).toString('ascii').replace(/\0.*$/, ''),
      vsize: buf.readUInt32LE(off + 8),
      va: buf.readUInt32LE(off + 12),
      rawSize,
      rawPtr,
    });
  }

  const text = sections.find((s) => s.name === '.text');
  if (!text) {
    throw new Error('PE 缺少 .text 代码段');
  }
  return { machine, arch, imageBase, sections, text };
}

/**
 * Translate a PE virtual address to its file offset.
 * @returns {number} file offset, or -1 when the VA is not backed by file data
 */
function peVaToFileOffset(pe, va) {
  const rva = Number(va) - pe.imageBase;
  if (!Number.isFinite(rva) || rva < 0) return -1;
  for (const s of pe.sections) {
    if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rawSize)) {
      const delta = rva - s.va;
      return delta < s.rawSize ? s.rawPtr + delta : -1;
    }
  }
  return -1;
}

/**
 * Locate Go functions in a PE32+ binary. Go `.pclntab` is embedded in `.rdata`
 * (no dedicated section), and Windows pclntab headers store textStart=0, so
 * function entry offsets are resolved against the `.text` raw file offset.
 */
function findPeGoFunctions(buf, pe, targetSuffixes, options = {}) {
  return scanGopclntabBySuffix(buf, targetSuffixes, {
    minLC: pe.arch === 'arm64' ? 0x04 : 0x01,
    maxNfunc: options.maxNfunc ?? 5000000,
    resolveBase: (pclnOff, textStart) => {
      let textOff = textStart ? peVaToFileOffset(pe, textStart) : -1;
      let source = 'pe_text_va';
      if (textOff < 0) {
        textOff = pe.text.rawPtr;
        source = 'pe_text_section';
      }
      return { goTextOff: textOff, goTextVA: pe.imageBase + pe.text.va, source };
    },
  });
}

function decodeX64JneOrJmp(buf, off, fnEnd) {
  if (off + 2 > fnEnd) return null;
  const b0 = buf[off];
  const b1 = buf[off + 1];
  if (b0 === 0x0f && b1 === 0x85 && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    const patched = Buffer.alloc(6);
    patched[0] = 0x90;
    patched[1] = 0xe9;
    patched.writeInt32LE(rel32, 2);
    return { len: 6, state: 'unpatched', target: off + 6 + rel32, patched };
  }
  if (b0 === 0x90 && b1 === 0xe9 && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    return { len: 6, state: 'patched', target: off + 6 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === 0xe9 && off + 6 <= fnEnd && buf[off + 5] === 0x90) {
    const rel32 = buf.readInt32LE(off + 1);
    return { len: 6, state: 'patched', target: off + 5 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === 0x75) {
    const rel8 = buf.readInt8(off + 1);
    const patched = Buffer.from([0xeb, buf[off + 1]]);
    return { len: 2, state: 'unpatched', target: off + 2 + rel8, patched };
  }
  if (b0 === 0xeb) {
    const rel8 = buf.readInt8(off + 1);
    return { len: 2, state: 'patched', target: off + 2 + rel8, patched: Buffer.from(buf.subarray(off, off + 2)) };
  }
  return null;
}

/**
 * Match the 9th-byte check of the "free-tier" literal:
 *   cmp byte ptr [rX + 8], 0x72
 * Go's amd64 backend emits this as `80 7X 08 72` (low registers) or with a
 * REX prefix `41 80 7X 08 72` (r8-r15), and uses a SIB byte for rsp/r12.
 * @returns {number} offset right after the instruction, or -1 when no match
 */
function matchCmpByteDisp8Imm72(buf, q, fnEnd) {
  let o = q;
  if (o < fnEnd && buf[o] >= 0x40 && buf[o] <= 0x4f) o++;
  if (o + 4 > fnEnd || buf[o] !== 0x80) return -1;
  const modrm = buf[o + 1];
  if ((modrm & 0xf8) !== 0x78) return -1; // mod=01 (disp8), reg=111 (/7 cmp)
  const rm = modrm & 0x07;
  if (rm === 0x04) {
    // SIB form: 80 7c <sib> 08 72
    if (o + 5 > fnEnd || buf[o + 3] !== 0x08 || buf[o + 4] !== 0x72) return -1;
    return o + 5;
  }
  if (buf[o + 2] !== 0x08 || buf[o + 3] !== 0x72) return -1;
  return o + 4;
}

/**
 * Determine whether a branch target eventually reaches `loopTop`.
 * Go often routes the "tier != free-tier" exit through a trampoline that first
 * re-materializes the constant (movabs rX, imm64) and then jumps back to the
 * loop header, so a direct target comparison against loopTop is not enough.
 */
function branchTargetReaches(buf, fromTarget, loopTop, fnStart, fnEnd, maxHops = 3) {
  let cur = fromTarget;
  for (let i = 0; i <= maxHops; i++) {
    if (cur === loopTop) return true;
    if (cur < fnStart || cur >= fnEnd) return false;
    let next = null;
    if (buf[cur] === 0xeb) {
      next = cur + 2 + buf.readInt8(cur + 1);
    } else if (buf[cur] === 0xe9 && cur + 5 <= fnEnd) {
      next = cur + 5 + buf.readInt32LE(cur + 1);
    } else if ((buf[cur] === 0x48 || buf[cur] === 0x49) && buf[cur + 1] >= 0xb8 && buf[cur + 1] <= 0xbf) {
      // movabs rX, imm64 followed by (optional nops and) an unconditional jump
      let a = cur + 10;
      while (a < fnEnd && buf[a] === 0x90) a++;
      if (a + 2 <= fnEnd && buf[a] === 0xeb) {
        next = a + 2 + buf.readInt8(a + 1);
      } else if (a + 5 <= fnEnd && buf[a] === 0xe9) {
        next = a + 5 + buf.readInt32LE(a + 1);
      }
    }
    if (next === null) return false;
    cur = next;
  }
  return cur === loopTop;
}

function isX64NilReturnTarget(buf, target, fnStart, fnEnd) {
  let cur = target;
  for (let hop = 0; hop < 4; hop++) {
    if (cur < fnStart || cur >= fnEnd) return false;
    if (buf[cur] === 0xeb && cur + 2 <= fnEnd) {
      cur = cur + 2 + buf.readInt8(cur + 1);
      continue;
    }
    if (buf[cur] === 0xe9 && cur + 5 <= fnEnd) {
      cur = cur + 5 + buf.readInt32LE(cur + 1);
      continue;
    }
    if ((buf[cur] === 0x48 || buf[cur] === 0x49) && buf[cur + 1] >= 0xb8 && buf[cur + 1] <= 0xbf) {
      let a = cur + 10;
      while (a < fnEnd && buf[a] === 0x90) a++;
      if (a + 2 <= fnEnd && buf[a] === 0xeb) {
        cur = a + 2 + buf.readInt8(a + 1);
        continue;
      }
      if (a + 5 <= fnEnd && buf[a] === 0xe9) {
        cur = a + 5 + buf.readInt32LE(a + 1);
        continue;
      }
      return false;
    }
    break;
  }
  if (cur < fnStart || cur + 2 > fnEnd) return false;
  let o = cur;
  if (buf[o] === 0x48 && o + 2 < fnEnd) o++;
  const isXorEax = (buf[o] === 0x31 || buf[o] === 0x33) && buf[o + 1] === 0xc0;
  const isMovEaxZero = buf[o] === 0xb8 && o + 5 <= fnEnd && buf.readUInt32LE(o + 1) === 0;
  if (!isXorEax && !isMovEaxZero) return false;
  let p = o + (isMovEaxZero ? 5 : 2);
  for (let i = 0; i < 8 && p + i < fnEnd; i++) {
    const b = buf[p + i];
    if (b === 0xc3) return true;
    if (b === 0x90 || b === 0xc9 || b === 0x5d) continue;
    return false;
  }
  return false;
}

function encodeX64UnconditionalJump(off, len, target) {
  if (len === 2) {
    const rel8 = target - (off + 2);
    if (rel8 < -128 || rel8 > 127) return null;
    const out = Buffer.alloc(2);
    out[0] = 0xeb;
    out.writeInt8(rel8, 1);
    return out;
  }
  if (len === 6) {
    const rel32 = target - (off + 6);
    if (rel32 < -0x80000000 || rel32 > 0x7fffffff) return null;
    const out = Buffer.alloc(6);
    out[0] = 0x90;
    out[1] = 0xe9;
    out.writeInt32LE(rel32, 2);
    return out;
  }
  return null;
}

/**
 * Shared adaptive x86-64 instruction-pattern analyzer for authclient free-tier gates.
 * Works on both Linux ELF64 and Windows PE32+ Go binaries (identical Go amd64 codegen).
 *
 * Handles two polarities of the same loop shape:
 *  - deny-on-match (ValidateAndOnboardAccount <= v2.39): finding "free-tier" leads to the
 *    restricted path, so patch the length branch to jump past the compare (loop header).
 *  - allow-on-match (checkFreeTierEligibility v2.43.1+): finding "free-tier" returns nil,
 *    so patch the length branch to jump to that nil return instead.
 */
function analyzeX64RegionInRange(buf, fnStart, fnEnd, fnName) {
  const hasFreeTieConst = buf.indexOf(FREE_TIE_BYTES, fnStart) >= fnStart && buf.indexOf(FREE_TIE_BYTES, fnStart) < fnEnd;
  const candidates = [];
  const seenJOff = new Set();

  for (let p = fnStart; p < fnEnd - 24; p++) {
    let cmpLen = 0;
    if ((buf[p] === 0x48 || buf[p] === 0x49) && buf[p + 1] === 0x83 && (buf[p + 2] & 0xf8) === 0xf8 && buf[p + 3] === 0x09) {
      cmpLen = 4;
    } else if (
      buf[p] === 0x83 &&
      (buf[p + 1] & 0xf8) === 0xf8 &&
      buf[p + 2] === 0x09 &&
      !(p > fnStart && (buf[p - 1] === 0x48 || buf[p - 1] === 0x49))
    ) {
      cmpLen = 3;
    } else {
      continue;
    }

    const jOff = p + cmpLen;
    if (seenJOff.has(jOff)) continue;
    const br = decodeX64JneOrJmp(buf, jOff, fnEnd);
    if (!br) continue;

    const afterBr = jOff + br.len;
    const freeIdx = buf.indexOf(FREE_TIE_BYTES, afterBr);
    if (freeIdx < 0 || freeIdx > afterBr + 16) continue;

    let tailEnd = null;
    let loopTop = null;
    const tailScanEnd = Math.min(fnEnd - 6, freeIdx + 0x30);
    for (let q = freeIdx + 8; q < tailScanEnd; q++) {
      const nextQ = matchCmpByteDisp8Imm72(buf, q, fnEnd);
      if (nextQ < 0 || nextQ + 2 > fnEnd) continue;
      let tTarget = null;
      let tEnd = null;
      if (buf[nextQ] === 0x0f && buf[nextQ + 1] === 0x85 && nextQ + 6 <= fnEnd) {
        tTarget = nextQ + 6 + buf.readInt32LE(nextQ + 2);
        tEnd = nextQ + 6;
      } else if (buf[nextQ] === 0x75) {
        tTarget = nextQ + 2 + buf.readInt8(nextQ + 1);
        tEnd = nextQ + 2;
      }
      if (tTarget !== null && tTarget >= fnStart && tTarget < p) {
        loopTop = tTarget;
        tailEnd = tEnd;
        break;
      }
    }
    if (tailEnd === null || loopTop === null) continue;

    const loopExits = [];
    const loopScanEnd = Math.min(p, loopTop + 0x48);
    for (let r = loopTop; r < loopScanEnd - 2; r++) {
      let dest = null;
      if (buf[r] === 0x0f && buf[r + 1] >= 0x80 && buf[r + 1] <= 0x8f && r + 6 <= fnEnd) {
        dest = r + 6 + buf.readInt32LE(r + 2);
      } else if (buf[r] >= 0x70 && buf[r] <= 0x7f) {
        dest = r + 2 + buf.readInt8(r + 1);
      }
      if (dest !== null && dest >= tailEnd && dest < fnEnd) {
        loopExits.push({ offset: r, dest });
      }
    }
    if (loopExits.length === 0) continue;

    let immediateBreakTarget = null;
    if (tailEnd + 2 <= fnEnd && buf[tailEnd] === 0xeb) {
      immediateBreakTarget = tailEnd + 2 + buf.readInt8(tailEnd + 1);
    } else if (tailEnd + 5 <= fnEnd && buf[tailEnd] === 0xe9) {
      immediateBreakTarget = tailEnd + 5 + buf.readInt32LE(tailEnd + 1);
    }

    const isBreakOnly =
      immediateBreakTarget !== null && loopExits.some((e) => e.dest === immediateBreakTarget);
    const loopExitHasBody = loopExits.some((e) => e.dest > tailEnd + 0x10);
    const matchSuccessTarget = immediateBreakTarget !== null ? immediateBreakTarget : tailEnd;
    const matchIsNilReturn = isX64NilReturnTarget(buf, matchSuccessTarget, fnStart, fnEnd);
    const continueReachesLoop = branchTargetReaches(buf, br.target, loopTop, fnStart, fnEnd);

    let gateKind = null;
    if (!isBreakOnly && loopExitHasBody) {
      if (matchIsNilReturn) {
        if (br.state === 'unpatched' && continueReachesLoop) gateKind = 'allow_on_match';
        else if (br.state === 'patched' && br.target === matchSuccessTarget) gateKind = 'allow_on_match';
        else if (br.state === 'patched' && continueReachesLoop) gateKind = 'allow_on_match_wrong_direction';
      } else if (continueReachesLoop) {
        gateKind = 'deny_on_match';
      }
    }

    seenJOff.add(jOff);
    candidates.push({
      p,
      jOff,
      jLen: br.len,
      state: br.state,
      target: br.target,
      patched: br.patched,
      loopTop,
      tailEnd,
      matchSuccessTarget,
      matchIsNilReturn,
      gateKind,
      isBreakOnly,
    });
  }

  const targetGates = candidates.filter((c) => c.gateKind !== null);
  const allowed = candidates.filter((c) => c.isBreakOnly && c.gateKind === null);

  if (targetGates.length === 0) {
    return { ok: false, status: 'pattern_missing', code: 'PATTERN_NOT_FOUND', fnName, hasFreeTieConst, allowedTiersCount: allowed.length, error: '未找到 x86-64 free-tier 地区限制分支' };
  }
  if (targetGates.length > 1) {
    return { ok: false, status: 'ambiguous', code: 'AMBIGUOUS_MATCH', fnName, error: `在 ValidateAndOnboardAccount 中命中 ${targetGates.length} 处 x86-64 候选分支` };
  }
  if (allowed.some((c) => c.state !== 'unpatched')) {
    return { ok: false, status: 'corrupted_allowed_tiers', code: 'ALLOWED_TIERS_MODIFIED', fnName, error: '检测到 allowedTiers 循环被意外修改' };
  }

  const hit = targetGates[0];
  const isAllowGate = hit.gateKind !== 'deny_on_match';
  let status = hit.state;
  let patchedBytes = hit.patched;
  let targetOffset = hit.target;

  if (isAllowGate) {
    if (hit.gateKind === 'allow_on_match' && hit.state === 'patched') {
      patchedBytes = hit.patched;
      targetOffset = hit.matchSuccessTarget;
    } else {
      const encoded = encodeX64UnconditionalJump(hit.jOff, hit.jLen, hit.matchSuccessTarget);
      if (!encoded) {
        return {
          ok: false,
          status: 'out_of_range',
          code: 'BRANCH_OUT_OF_RANGE',
          fnName,
          error: '地区解锁跳转分支距离超出 x86-64 跳转范围',
        };
      }
      patchedBytes = encoded;
      targetOffset = hit.matchSuccessTarget;
      status = 'unpatched';
    }
  }

  return {
    ok: true,
    arch: 'x86-64',
    status,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: hit.p,
    branchOffset: hit.jOff,
    branchLength: hit.jLen,
    targetOffset,
    currentBytes: Buffer.from(buf.subarray(hit.jOff, hit.jOff + hit.jLen)),
    patchedBytes,
    gateKind: hit.gateKind,
    wrongDirection: hit.gateKind === 'allow_on_match_wrong_direction',
    allowedTiersCount: allowed.length,
    hasFreeTieConst,
  };
}

module.exports = {
  sha256Buffer,
  signExtend,
  readCString,
  decodeArm64BneTarget,
  decodeArm64CondBranchTarget,
  decodeArm64UncondBranchTarget,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
  parsePe64,
  peVaToFileOffset,
  findPeGoFunctions,
  analyzeX64RegionInRange,
};
