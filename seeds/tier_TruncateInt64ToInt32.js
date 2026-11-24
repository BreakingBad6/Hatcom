// TruncateInt64ToInt32: dirty-high-word 64->32 wrap via BigInt.asIntN/asUintN(32, x + (x << 32n))
// NOTE (g2): the machine-level TruncateInt64ToInt32 is wasm lowering; the pure-JS
// reachable form is the BigIntAsIntN/BigIntAsUintN(32) wrap — probed here in both an
// arithmetic context (shifted sum) and a compare context (low-word invariant).
function f(x) {
  const wide = x + (x << 32n);              // high word dirtied by shift+add
  const loS  = BigInt.asIntN(32, wide);     // signed low-word wrap (truncate + sext)
  const loU  = BigInt.asUintN(32, wide);    // unsigned low-word wrap (truncate + zext)
  // Invariant if truncation is correct: low word of wide == low word of x,
  // because (x << 32n) contributes nothing to the low 32 bits.
  const ok = loS === BigInt.asIntN(32, x) && loU === BigInt.asUintN(32, x);
  // Fold both wraps + the compare into ONE BigInt so nothing is dead-code-eliminated:
  // high half = unsigned wrap, low half = re-wrapped signed wrap, +1 if invariant held.
  return (loU << 32n) + BigInt.asUintN(32, loS) + (ok ? 1n : 0n);
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  0xdeadbeef12345678n,   // dirty high word, nonzero low word
  0x0000000180000000n,   // bit-31 set in low word, small nonzero high word
  0xffffffffn,           // all-ones low word, zero high word
  -1n,                   // all-ones both words (sign-extension probe)
  0n,
  1n,
  0x7fffffffn,           // max positive int32 low word
  0x80000000n,           // min negative int32 low word
  0x0000000100000000n,   // zero low word, nonzero high word
  0x0000000180000001n,   // bit-31 edge + 1
  0x000000017fffffffn,   // bit-31 edge - 1
  0xdeadbeef00000001n,   // dirty high word, tiny low word
  0xffffffff00000000n,   // low word zero, high word saturated
  0x00000000ffffffffn,   // low word saturated, high word zero
  -0x80000000n,          // negative spanning exactly the bit-31 boundary
  -0x12345678n,          // negative with nonzero pattern in both words
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: dirty-high / negative BigInts (same shape)
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (also trains full feedback)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");