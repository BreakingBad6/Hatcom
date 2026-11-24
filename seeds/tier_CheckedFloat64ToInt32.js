// Target: CheckedFloat64ToInt32 — Float64 add (fractional) truncated by `| 0`
function f(x) {
  // `x + 0.5` always produces a Float64 with a fractional part, so the
  // SpeculativeNumberAdd result is typed `Number` and is NEVER provably
  // Signed32. Feeding it to `| 0` therefore goes through the *checked*
  // Float64->Word32 conversion (CheckedFloat64ToInt32), not the unchecked
  // TruncateFloat64ToWord32 branch used when the type is Signed32.
  // (Using Math.trunc here would be special-cased to an unchecked truncate,
  //  and warming on small ints alone would narrow the type to Signed32.)
  return (x + 0.5) | 0;
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [
  0.5,             // in-range fractional: warmup + absorb-call shape
  -0.5,
  2147483648,      // 2^31        -> out of int32 range
  -2147483649,     // -2^31 - 1   -> out of int32 range
  2147483647,      // 2^31 - 1    -> max int32 edge
  NaN,
  -2147483648,     // min int32
  2147483647.5,    // just past max int32
  -2147483648.5,   // just past min int32
  Infinity,
  -Infinity,
  4294967296,      // 2^32 wrap edge
  -4294967296,
  1.5,             // fractional discard
  -1.5,
  0,
  -0,
  31, 32, 33, 63,  // index/shift-ish small edges
  4294967295.5,
  -2147483647.5
];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);        // warmup: fractional + huge negative
const before = []; for (const x of INPUTS) before.push(f(x));   // interpreter truth
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);          // 0.5 is in-range -> no eager deopt
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth
let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");