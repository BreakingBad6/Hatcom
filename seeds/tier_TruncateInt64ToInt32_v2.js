// TruncateInt64ToInt32: 64->32 wrap of dirty-high-word values via BigInt.asIntN/asUintN(32, x * 0x100000001n) consumed as Number
// NOTE (g2): the machine-level TruncateInt64ToInt32 is the wasm i32.wrap_i64 lowering; the pure-JS reachable form is the
// BigIntAsIntN/BigIntAsUintN(32) wrap. New angle vs the prior seed: the upstream dirtying op is a MULTIPLY by 0x100000001n
// (algebraically x + (x<<32n), but a different op for the wrap to merge with), and the wraps are consumed through the
// Number(BigInt.asIntN(32, ...)) surface in a COMPARE context, folded into one Number: verdict mask in the high bits,
// surviving unsigned low word in the low bits.
function f(x) {
  const wide = x * 0x100000001n;               // mul-form dirty high word; low 32 bits of wide == low 32 bits of x
  const s = Number(BigInt.asIntN(32, wide));   // signed wrap to double (truncate + sext)
  const u = Number(BigInt.asUintN(32, wide));  // unsigned wrap to double (truncate + zext)
  const eS = Number(BigInt.asIntN(32, x));     // reference: wrap of raw x, no upstream op to merge with
  const eU = Number(BigInt.asUintN(32, x));
  // bit0: signed low word survived; bit1: unsigned low word survived; bit2: sext/zext delta (0 or 2^32) matched
  const m = (s === eS ? 0 : 1) | (u === eU ? 0 : 2) | (u - s === eU - eS ? 0 : 4);
  return m * 4294967296 + u;                   // mask in high bits + surviving low word: any leak shows up here
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  0xdeadbeef12345678n,   // dirty high word, nonzero low word (boundary)
  0x0000000180000000n,   // bit 31 set in low word, small nonzero high word (boundary)
  0xffffffffn,           // all-ones low word, zero high word (boundary)
  0xdeadbeefdeadbeefn,   // repeated pattern: high word == low word
  0xffffffff00000000n,   // zero low word, dirty high word (high-word leak is maximally visible)
  0x0000000180000001n,   // bit-31-set low word +1 crossing with the 0x00000001 high word
  0x7fffffffn,           // max positive int32 bit pattern
  0x80000000n,           // min negative int32 bit pattern (sext vs zext diverge maximally)
  2147483647n,
  -2147483648n,
  0xffffffffffffffffn,   // all-ones 64-bit: multiply wraps through 2^96
  0n,
  1n,
  -1n,                   // all-ones both words, sign-extension probe (boundary)
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: dirty-high positive BigInt + negative BigInt shapes
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (Ignition)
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