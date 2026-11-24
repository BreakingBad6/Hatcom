// ChangeInt32ToInt64 [P0] word32-to-word64: asUintN(64) equality probe + asIntN(32) round-trip + DataView-fed typed-array index materialization, folded into a failure bitmask
const ta = new Int32Array(16);
for (let k = 0; k < 16; k++) ta[k] = 0x2000 + k;
const dv = new DataView(new ArrayBuffer(4));
dv.setUint32(0, 0x89abcdef, true);            // bit-31-set Word32 source TurboFan cannot constant-fold

function f(x) {
  const w = x | 0;                            // Word32 operand; bit 31 is the probe
  const u64 = BigInt.asUintN(64, BigInt(w));  // front door: ChangeInt32ToInt64 consumed as zero-extended 64-bit
  const s64 = BigInt.asIntN(64, BigInt(w));   // companion sign-extended view of the same word
  const dvw = dv.getUint32(0, true);          // second Word32 with bit 31 set, from a load context
  const idx = (w ^ dvw) >>> 28;               // 0..15, keeps the element load in bounds
  const slot = ta[idx];                       // index materialization path on the element access
  let bad = 0;
  if ((s64 >> 32n) !== BigInt(w >> 31)) bad |= 1;        // high word must equal the sign extension of w
  if ((u64 & 0xffffffffn) !== BigInt(w >>> 0)) bad |= 2; // low word must equal the unsigned magnitude
  if (BigInt.asIntN(32, u64) !== BigInt(w)) bad |= 4;    // 64->32 wrap round-trip must restore w exactly
  if ((slot - 0x2000) !== idx) bad |= 8;                 // load must land on the computed index slot
  return bad;                                 // 0 = every extension invariant held
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  -1, -2, -32, -33, -2147483647, -2147483648,
  0, 1, 31, 32, 33, 63,
  0x3fffffff, 0x40000000, 2147483646, 2147483647,
  4294967295, 4294967296
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: negative and huge-positive shapes, matching boundaries
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (Ignition/Sparkplug)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth (TurboFan)

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");