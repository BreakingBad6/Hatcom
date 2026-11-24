// ChangeInt32ToInt64 [P0] word32-to-word64: sign extension probed via BigInt.asIntN(64, BigInt(x|0)) high-word packing + typed-array index materialization
const ta = new Int32Array(8);
for (let k = 0; k < 8; k++) ta[k] = 0x1000 + k;

function f(x) {
  const w = x | 0;                                            // Word32-typed operand (bit 31 is the probe)
  const sext = BigInt.asIntN(64, BigInt(w));                  // front door: ChangeInt32ToInt64
  const zext = BigInt.asUintN(64, BigInt(w));                 // companion zero-extension path
  const packed = BigInt.asUintN(64, (sext << 32n) | (zext & 0xffffffffn)); // high word must equal sign extension of w
  const idx = (((w % 8) + 8) % 8) | 0;                        // Int32 index arithmetic kept in 0..7 (always in bounds)
  const slot = BigInt(ta[idx]);                               // index materialized into the 64-bit load index
  return packed ^ slot;                                       // fold load + both extension paths into one compared BigInt
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  -1, -2147483648, -2147483647, -33, -32, -2,
  0, 1, 31, 32, 33, 63,
  0x40000000, 2147483646, 2147483647
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: negative and huge-positive int32 shapes, matching boundaries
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