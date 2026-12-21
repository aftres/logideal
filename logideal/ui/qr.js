/* LogiDeal QR renderer (v0.2.6) — real QR Code Model 2, no dependencies.
 *
 * Adapted from the QR Code generator algorithm by Project Nayuki
 * (https://www.nayuki.io/page/qr-code-generator-library, MIT License,
 * Copyright (c) Project Nayuki). Byte mode, versions 1–40, ECC levels
 * L/M/Q/H, automatic smallest version and mask selection.
 * Exposes window.LogiQR = { encode(text, ecc?), draw(canvas, text, opts?) }.
 */
(function (root) {
  'use strict';

  var ECC_MAP = {
    L: { ordinal: 0, formatBits: 1 },
    M: { ordinal: 1, formatBits: 0 },
    Q: { ordinal: 2, formatBits: 3 },
    H: { ordinal: 3, formatBits: 2 },
  };
  var ECC_CODEWORDS_PER_BLOCK = [
    [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  ];
  var NUM_ERROR_CORRECTION_BLOCKS = [
    [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
  ];
  var PENALTY_N1 = 3, PENALTY_N2 = 3, PENALTY_N3 = 40, PENALTY_N4 = 10;

  function numRawDataModules(ver) {
    var result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      var numAlign = Math.floor(ver / 7) + 2;
      result -= (25 * numAlign - 10) * numAlign - 55;
      if (ver >= 7) result -= 36;
    }
    return result;
  }
  function numDataCodewords(ver, ecl) {
    return Math.floor(numRawDataModules(ver) / 8)
      - ECC_CODEWORDS_PER_BLOCK[ecl.ordinal][ver] * NUM_ERROR_CORRECTION_BLOCKS[ecl.ordinal][ver];
  }
  function getBit(x, i) { return ((x >>> i) & 1) !== 0; }
  function appendBits(val, len, bb) {
    for (var i = len - 1; i >= 0; i--) bb.push((val >>> i) & 1);
  }
  function gfMul(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((y >>> i) & 1) * x;
    }
    return z & 0xff;
  }
  function rsDivisor(degree) {
    var result = [];
    for (var i = 0; i < degree - 1; i++) result.push(0);
    result.push(1);
    var root = 1;
    for (var k = 0; k < degree; k++) {
      for (var j = 0; j < result.length; j++) {
        result[j] = gfMul(result[j], root);
        if (j + 1 < result.length) result[j] ^= result[j + 1];
      }
      root = gfMul(root, 0x02);
    }
    return result;
  }
  function rsRemainder(data, divisor) {
    var result = divisor.map(function () { return 0; });
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ result.shift();
      result.push(0);
      for (var j = 0; j < divisor.length; j++) result[j] ^= gfMul(divisor[j], factor);
    }
    return result;
  }

  function alignmentPositions(ver, size) {
    if (ver === 1) return [];
    var numAlign = Math.floor(ver / 7) + 2;
    var step = Math.floor((ver * 8 + numAlign * 3 + 5) / (numAlign * 4 - 4)) * 2;
    var result = [6];
    for (var pos = size - 7; result.length < numAlign; pos -= step) result.splice(1, 0, pos);
    return result;
  }

  function makeQr(version, ecl, dataCodewords, forcedMask) {
    var size = version * 4 + 17;
    var modules = [], isFunction = [];
    for (var y0 = 0; y0 < size; y0++) {
      var r1 = [], r2 = [];
      for (var x0 = 0; x0 < size; x0++) { r1.push(false); r2.push(false); }
      modules.push(r1); isFunction.push(r2);
    }
    function setFn(x, y, dark) { modules[y][x] = dark; isFunction[y][x] = true; }

    // Function patterns
    for (var i = 0; i < size; i++) { setFn(6, i, i % 2 === 0); setFn(i, 6, i % 2 === 0); }
    function finder(cx, cy) {
      for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        var xx = cx + dx, yy = cy + dy;
        if (xx >= 0 && xx < size && yy >= 0 && yy < size) setFn(xx, yy, dist !== 2 && dist !== 4);
      }
    }
    finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
    var align = alignmentPositions(version, size);
    for (var ai = 0; ai < align.length; ai++) for (var aj = 0; aj < align.length; aj++) {
      if ((ai === 0 && aj === 0) || (ai === 0 && aj === align.length - 1) || (ai === align.length - 1 && aj === 0)) continue;
      var ax = align[ai], ay = align[aj];
      for (var ddy = -2; ddy <= 2; ddy++) for (var ddx = -2; ddx <= 2; ddx++) {
        setFn(ax + ddx, ay + ddy, Math.max(Math.abs(ddx), Math.abs(ddy)) !== 1);
      }
    }
    function drawFormat(mask) {
      var data = ecl.formatBits << 3 | mask;
      var rem = data;
      for (var k = 0; k < 10; k++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      var bits = (data << 10 | rem) ^ 0x5412;
      for (var p = 0; p <= 5; p++) setFn(8, p, getBit(bits, p));
      setFn(8, 7, getBit(bits, 6)); setFn(8, 8, getBit(bits, 7)); setFn(7, 8, getBit(bits, 8));
      for (var q = 9; q < 15; q++) setFn(14 - q, 8, getBit(bits, q));
      for (var r = 0; r < 8; r++) setFn(size - 1 - r, 8, getBit(bits, r));
      for (var s = 8; s < 15; s++) setFn(8, size - 15 + s, getBit(bits, s));
      setFn(8, size - 8, true);
    }
    function drawVersion() {
      if (version < 7) return;
      var rem = version;
      for (var k = 0; k < 12; k++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      var bits = version << 12 | rem;
      for (var p = 0; p < 18; p++) {
        var color = getBit(bits, p);
        var a = size - 11 + p % 3;
        var b = Math.floor(p / 3);
        setFn(a, b, color); setFn(b, a, color);
      }
    }
    drawFormat(0);
    drawVersion();

    // Error correction + interleave
    var numBlocks = NUM_ERROR_CORRECTION_BLOCKS[ecl.ordinal][version];
    var blockEccLen = ECC_CODEWORDS_PER_BLOCK[ecl.ordinal][version];
    var rawCodewords = Math.floor(numRawDataModules(version) / 8);
    var numShortBlocks = numBlocks - rawCodewords % numBlocks;
    var shortBlockLen = Math.floor(rawCodewords / numBlocks);
    var blocks = [], rsDiv = rsDivisor(blockEccLen);
    for (var bi = 0, dk = 0; bi < numBlocks; bi++) {
      var dat = dataCodewords.slice(dk, dk + shortBlockLen - blockEccLen + (bi < numShortBlocks ? 0 : 1));
      dk += dat.length;
      var ecc = rsRemainder(dat, rsDiv);
      if (bi < numShortBlocks) dat.push(0);
      blocks.push(dat.concat(ecc));
    }
    var allCodewords = [];
    for (var ci = 0; ci < blocks[0].length; ci++) {
      for (var bj = 0; bj < blocks.length; bj++) {
        if (ci !== shortBlockLen - blockEccLen || bj >= numShortBlocks) allCodewords.push(blocks[bj][ci]);
      }
    }

    // Draw codewords zigzag
    var bitIndex = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (!isFunction[y][x] && bitIndex < allCodewords.length * 8) {
            modules[y][x] = getBit(allCodewords[bitIndex >>> 3], 7 - (bitIndex & 7));
            bitIndex++;
          }
        }
      }
    }

    function maskAt(mask, x, y) {
      switch (mask) {
        case 0: return (x + y) % 2 === 0;
        case 1: return y % 2 === 0;
        case 2: return x % 3 === 0;
        case 3: return (x + y) % 3 === 0;
        case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
        case 5: return (x * y) % 2 + (x * y) % 3 === 0;
        case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
        case 7: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
      }
      return false;
    }
    function applyMask(mask) {
      for (var yy = 0; yy < size; yy++) for (var xx = 0; xx < size; xx++) {
        if (!isFunction[yy][xx] && maskAt(mask, xx, yy)) modules[yy][xx] = !modules[yy][xx];
      }
    }
    function penaltyCountPatterns(hist) {
      var n = hist[1];
      var core = n > 0 && hist[2] === n && hist[3] === n * 3 && hist[4] === n && hist[5] === n;
      return (core && hist[0] >= n * 4 && hist[6] >= n ? 1 : 0)
        + (core && hist[6] >= n * 4 && hist[0] >= n ? 1 : 0);
    }
    function addHistory(len, hist) {
      if (hist[0] === 0) len += size;
      hist.pop(); hist.unshift(len);
    }
    function terminateAndCount(color, len, hist) {
      if (color) { addHistory(len, hist); len = 0; }
      len += size;
      addHistory(len, hist);
      return penaltyCountPatterns(hist);
    }
    function penaltyScore() {
      var result = 0;
      for (var yy = 0; yy < size; yy++) {
        var color = false, run = 0, hist = [0, 0, 0, 0, 0, 0, 0];
        for (var xx = 0; xx < size; xx++) {
          if (modules[yy][xx] === color) {
            run++;
            if (run === 5) result += PENALTY_N1; else if (run > 5) result++;
          } else {
            addHistory(run, hist);
            if (!color) result += penaltyCountPatterns(hist) * PENALTY_N3;
            color = modules[yy][xx]; run = 1;
          }
        }
        result += terminateAndCount(color, run, hist) * PENALTY_N3;
      }
      for (var xx2 = 0; xx2 < size; xx2++) {
        var color2 = false, run2 = 0, hist2 = [0, 0, 0, 0, 0, 0, 0];
        for (var yy2 = 0; yy2 < size; yy2++) {
          if (modules[yy2][xx2] === color2) {
            run2++;
            if (run2 === 5) result += PENALTY_N1; else if (run2 > 5) result++;
          } else {
            addHistory(run2, hist2);
            if (!color2) result += penaltyCountPatterns(hist2) * PENALTY_N3;
            color2 = modules[yy2][xx2]; run2 = 1;
          }
        }
        result += terminateAndCount(color2, run2, hist2) * PENALTY_N3;
      }
      for (var by = 0; by < size - 1; by++) for (var bx = 0; bx < size - 1; bx++) {
        var c = modules[by][bx];
        if (c === modules[by][bx + 1] && c === modules[by + 1][bx] && c === modules[by + 1][bx + 1]) result += PENALTY_N2;
      }
      var dark = 0;
      for (var dy2 = 0; dy2 < size; dy2++) for (var dx2 = 0; dx2 < size; dx2++) if (modules[dy2][dx2]) dark++;
      var total = size * size;
      var k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
      result += k * PENALTY_N4;
      return result;
    }

    var mask = forcedMask;
    if (mask == null || mask < 0) {
      var minPenalty = Infinity;
      for (var m = 0; m < 8; m++) {
        applyMask(m); drawFormat(m);
        var p = penaltyScore();
        if (p < minPenalty) { mask = m; minPenalty = p; }
        applyMask(m);
      }
    }
    applyMask(mask);
    drawFormat(mask);
    return { version: version, size: size, mask: mask, modules: modules };
  }

  function encode(text, eccName) {
    var ecl = ECC_MAP[String(eccName || 'L').toUpperCase()] || ECC_MAP.L;
    var bytes = new TextEncoder().encode(String(text == null ? '' : text));
    var version = 1, dataBitsCapacity = 0, ccBits = 8;
    for (; version <= 40; version++) {
      ccBits = version <= 9 ? 8 : 16;
      dataBitsCapacity = numDataCodewords(version, ecl) * 8;
      if (4 + ccBits + bytes.length * 8 <= dataBitsCapacity) break;
    }
    if (version > 40) throw new RangeError('text too long for a QR code');
    var bb = [];
    appendBits(0x4, 4, bb);
    appendBits(bytes.length, ccBits, bb);
    for (var i = 0; i < bytes.length; i++) appendBits(bytes[i], 8, bb);
    appendBits(0, Math.min(4, dataBitsCapacity - bb.length), bb);
    appendBits(0, (8 - bb.length % 8) % 8, bb);
    for (var pad = 0xec; bb.length < dataBitsCapacity; pad ^= 0xec ^ 0x11) appendBits(pad, 8, bb);
    var dataCodewords = [];
    for (var k = 0; k < bb.length; k += 8) {
      var v = 0;
      for (var b = 0; b < 8; b++) v = (v << 1) | bb[k + b];
      dataCodewords.push(v);
    }
    return makeQr(version, ecl, dataCodewords, -1);
  }

  function draw(canvas, text, opts) {
    if (!canvas) return null;
    opts = opts || {};
    var qr = encode(text, opts.ecc || 'L');
    var quiet = opts.quiet == null ? 4 : opts.quiet;
    var scale = opts.scale || Math.max(2, Math.floor(360 / (qr.size + quiet * 2)));
    var px = (qr.size + quiet * 2) * scale;
    canvas.width = px; canvas.height = px;
    canvas.style.width = Math.min(360, px) + 'px';
    canvas.style.height = canvas.style.width;
    var ctx = canvas.getContext('2d');
    var dark = opts.dark || '#0a1220';
    var light = opts.light || '#ffffff';
    ctx.fillStyle = light; ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = dark;
    for (var y = 0; y < qr.size; y++) for (var x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
    return qr;
  }

  root.LogiQR = { encode: encode, draw: draw };
})(typeof window !== 'undefined' ? window : globalThis);
