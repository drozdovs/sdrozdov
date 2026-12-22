/* ==========================================================================
   Offline ISO/IEC 18004 QR Code Generator (Byte mode, ECC Level M, Ver 1-10)
   Renders pure SVG via createElementNS — zero external scripts, zero innerHTML.
   ========================================================================== */
(function (global) {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';

  // Version 1..10 table for Error Correction Level M:
  // [totalCodewords, ecCodewordsPerBlock, numBlocksGroup1, dataCwGroup1, numBlocksGroup2, dataCwGroup2, alignmentCoords]
  var VER_TABLE = {
    1:  [26,  10, 1, 16, 0, 0,  []],
    2:  [44,  16, 1, 28, 0, 0,  [6, 18]],
    3:  [70,  26, 1, 44, 0, 0,  [6, 22]],
    4:  [100, 18, 2, 32, 0, 0,  [6, 26]],
    5:  [134, 24, 2, 43, 0, 0,  [6, 30]],
    6:  [172, 16, 4, 27, 0, 0,  [6, 34]],
    7:  [196, 18, 4, 31, 0, 0,  [6, 22, 38]],
    8:  [242, 22, 2, 38, 2, 39, [6, 24, 42]],
    9:  [292, 22, 3, 36, 2, 37, [6, 26, 46]],
    10: [346, 26, 4, 43, 1, 44, [6, 28, 50]]
  };

  // Version info (18-bit BCH) for versions 7..10
  var VERSION_BITS = {
    7:  0x07C94,
    8:  0x085BC,
    9:  0x09A99,
    10: 0x0A4D3
  };

  // Precomputed Format info (15-bit BCH masked with 0x5412) for ECC Level M (00), masks 0..7
  var FORMAT_BITS_M = [
    0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0
  ];

  // GF(256) arithmetic (primitive polynomial 0x11D)
  var GF_EXP = new Uint8Array(512);
  var GF_LOG = new Uint8Array(256);
  (function initGF() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11D;
    }
    for (var j = 255; j < 512; j++) {
      GF_EXP[j] = GF_EXP[j - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    var poly = [1];
    for (var i = 0; i < degree; i++) {
      var next = new Array(poly.length + 1).fill(0);
      var root = GF_EXP[i];
      for (var j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], root);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, ecCount) {
    var gen = rsGeneratorPoly(ecCount);
    var rem = new Uint8Array(ecCount);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ rem[0];
      for (var j = 0; j < ecCount - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
      }
      rem[ecCount - 1] = gfMul(gen[ecCount], factor);
    }
    return rem;
  }

  function chooseVersion(byteLen) {
    for (var v = 1; v <= 10; v++) {
      var info = VER_TABLE[v];
      var dataCap = info[2] * info[3] + info[4] * info[5];
      var ccBits = v <= 9 ? 8 : 16;
      var neededBits = 4 + ccBits + byteLen * 8;
      if (neededBits <= dataCap * 8) return v;
    }
    throw new Error('QR payload too large');
  }

  function buildCodewords(bytes, version) {
    var info = VER_TABLE[version];
    var ecPerBlock = info[1];
    var g1Count = info[2], g1Data = info[3];
    var g2Count = info[4], g2Data = info[5];
    var dataCap = g1Count * g1Data + g2Count * g2Data;

    var bits = [];
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    }

    // Mode indicator: Byte (0100)
    pushBits(0b0100, 4);
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (var i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }

    // Terminator (up to 4 zero bits)
    var maxBits = dataCap * 8;
    var term = Math.min(4, maxBits - bits.length);
    for (var t = 0; t < term; t++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    var dataCw = [];
    for (var b = 0; b < bits.length; b += 8) {
      var v = 0;
      for (var k = 0; k < 8; k++) v = (v << 1) | bits[b + k];
      dataCw.push(v);
    }

    var pad = [0xEC, 0x11];
    var pi = 0;
    while (dataCw.length < dataCap) {
      dataCw.push(pad[pi++ & 1]);
    }

    // Split into blocks & compute Reed-Solomon EC codewords
    var dataBlocks = [];
    var ecBlocks = [];
    var offset = 0;
    for (var b1 = 0; b1 < g1Count; b1++) {
      var blk1 = dataCw.slice(offset, offset + g1Data);
      offset += g1Data;
      dataBlocks.push(blk1);
      ecBlocks.push(rsRemainder(blk1, ecPerBlock));
    }
    for (var b2 = 0; b2 < g2Count; b2++) {
      var blk2 = dataCw.slice(offset, offset + g2Data);
      offset += g2Data;
      dataBlocks.push(blk2);
      ecBlocks.push(rsRemainder(blk2, ecPerBlock));
    }

    // Interleave data codewords, then EC codewords
    var out = [];
    var maxDataLen = Math.max(g1Data, g2Data);
    for (var c = 0; c < maxDataLen; c++) {
      for (var bi = 0; bi < dataBlocks.length; bi++) {
        if (c < dataBlocks[bi].length) out.push(dataBlocks[bi][c]);
      }
    }
    for (var e = 0; e < ecPerBlock; e++) {
      for (var ei = 0; ei < ecBlocks.length; ei++) {
        out.push(ecBlocks[ei][e]);
      }
    }
    return out;
  }

  function createMatrix(version, codewords) {
    var size = version * 4 + 17;
    var modules = Array.from({ length: size }, function () { return new Uint8Array(size); });
    var isFunc = Array.from({ length: size }, function () { return new Uint8Array(size); });

    function setFunc(r, c, dark) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      modules[r][c] = dark ? 1 : 0;
      isFunc[r][c] = 1;
    }

    function drawFinder(top, left) {
      for (var dr = -1; dr <= 7; dr++) {
        for (var dc = -1; dc <= 7; dc++) {
          var r = top + dr, c = left + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          var inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          var dark = inOuter && (
            dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
          );
          setFunc(r, c, dark);
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (var i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    // Alignment patterns (skip only the 3 corners occupied by finder patterns)
    var coords = VER_TABLE[version][6];
    var lastIdx = coords.length - 1;
    for (var ai = 0; ai < coords.length; ai++) {
      for (var aj = 0; aj < coords.length; aj++) {
        if ((ai === 0 && aj === 0) || (ai === 0 && aj === lastIdx) || (ai === lastIdx && aj === 0)) {
          continue;
        }
        var ar = coords[ai], ac = coords[aj];
        for (var dr = -2; dr <= 2; dr++) {
          for (var dc = -2; dc <= 2; dc++) {
            var dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(ar + dr, ac + dc, dist === 0 || dist === 2);
          }
        }
      }
    }

    // Reserve format info areas + dark module
    for (var fi = 0; fi <= 8; fi++) {
      if (fi !== 6) {
        setFunc(8, fi, false);
        setFunc(fi, 8, false);
      }
    }
    for (var fj = 0; fj < 8; fj++) {
      setFunc(8, size - 1 - fj, false);
      setFunc(size - 1 - fj, 8, false);
    }
    setFunc(size - 8, 8, true); // Dark module

    // Version info for versions >= 7
    if (version >= 7) {
      var vBits = VERSION_BITS[version];
      for (var vi = 0; vi < 18; vi++) {
        var bit = ((vBits >>> vi) & 1) === 1;
        var vr = Math.floor(vi / 3);
        var vc = size - 11 + (vi % 3);
        setFunc(vr, vc, bit);
        setFunc(vc, vr, bit);
      }
    }

    // Place data bits in zig-zag columns
    var bitIdx = 0;
    var totalBits = codewords.length * 8;
    var upward = true;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var step = 0; step < size; step++) {
        var row = upward ? size - 1 - step : step;
        for (var dx = 0; dx < 2; dx++) {
          var col = right - dx;
          if (!isFunc[row][col]) {
            var dark = false;
            if (bitIdx < totalBits) {
              dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
              bitIdx++;
            }
            modules[row][col] = dark ? 1 : 0;
          }
        }
      }
      upward = !upward;
    }

    // Evaluate all 8 masks and choose lowest penalty
    var bestMask = 0;
    var bestPenalty = Infinity;
    var bestGrid = null;

    for (var m = 0; m < 8; m++) {
      var grid = modules.map(function (rowArr) { return new Uint8Array(rowArr); });
      applyMask(grid, isFunc, size, m);
      drawFormatBits(grid, size, FORMAT_BITS_M[m]);
      var pen = scorePenalty(grid, size);
      if (pen < bestPenalty) {
        bestPenalty = pen;
        bestMask = m;
        bestGrid = grid;
      }
    }

    return { size: size, grid: bestGrid, mask: bestMask, version: version };
  }

  function maskBit(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    }
    return false;
  }

  function applyMask(grid, isFunc, size, mask) {
    for (var r = 0; r < size; r++) {
      for (var c = 0; c < size; c++) {
        if (!isFunc[r][c] && maskBit(mask, r, c)) {
          grid[r][c] ^= 1;
        }
      }
    }
  }

  function drawFormatBits(grid, size, bits) {
    // Bit 14 (MSB) to Bit 0 (LSB)
    var topLeftRow = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    var topLeftCol = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    for (var i = 0; i < 15; i++) {
      var val = (bits >>> (14 - i)) & 1;
      grid[topLeftRow[i]][topLeftCol[i]] = val;
      if (i < 7) {
        grid[size - 1 - i][8] = val;
      } else {
        grid[8][size - 15 + i] = val;
      }
    }
  }

  function scorePenalty(grid, size) {
    var penalty = 0;
    // Rule 1: runs of 5+ same color
    for (var r = 0; r < size; r++) {
      var runR = 1, runC = 1;
      for (var i = 1; i < size; i++) {
        if (grid[r][i] === grid[r][i - 1]) {
          runR++;
          if (runR === 5) penalty += 3;
          else if (runR > 5) penalty += 1;
        } else runR = 1;

        if (grid[i][r] === grid[i - 1][r]) {
          runC++;
          if (runC === 5) penalty += 3;
          else if (runC > 5) penalty += 1;
        } else runC = 1;
      }
    }
    // Rule 2: 2x2 blocks
    for (var y = 0; y < size - 1; y++) {
      for (var x = 0; x < size - 1; x++) {
        var v = grid[y][x];
        if (v === grid[y][x + 1] && v === grid[y + 1][x] && v === grid[y + 1][x + 1]) {
          penalty += 3;
        }
      }
    }
    // Rule 4: balance of dark modules
    var dark = 0;
    for (var r2 = 0; r2 < size; r2++) {
      for (var c2 = 0; c2 < size; c2++) dark += grid[r2][c2];
    }
    var pct = (dark * 100) / (size * size);
    penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return penalty;
  }

  function encode(text) {
    var bytes = new TextEncoder().encode(String(text || ''));
    var version = chooseVersion(bytes.length);
    var codewords = buildCodewords(bytes, version);
    return createMatrix(version, codewords);
  }

  function createSvgElement(text, pixelSize) {
    var qr = encode(text);
    var quiet = 4;
    var full = qr.size + quiet * 2;
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + full + ' ' + full);
    svg.setAttribute('width', String(pixelSize || 184));
    svg.setAttribute('height', String(pixelSize || 184));
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'QR-код для настройки 2FA');
    svg.setAttribute('shape-rendering', 'crispEdges');

    var bg = document.createElementNS(SVG_NS, 'rect');
    bg.setAttribute('width', String(full));
    bg.setAttribute('height', String(full));
    bg.setAttribute('fill', '#ffffff');
    svg.appendChild(bg);

    var d = '';
    for (var r = 0; r < qr.size; r++) {
      for (var c = 0; c < qr.size; c++) {
        if (qr.grid[r][c]) {
          d += 'M' + (c + quiet) + ',' + (r + quiet) + 'h1v1h-1z';
        }
      }
    }
    var path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', d);
    path.setAttribute('fill', '#111111');
    svg.appendChild(path);
    return svg;
  }

  global.SDQR = {
    encode: encode,
    createSvgElement: createSvgElement
  };
})(window);
