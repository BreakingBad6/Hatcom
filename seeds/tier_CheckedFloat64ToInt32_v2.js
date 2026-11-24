// Target: CheckedFloat64ToInt32 — double multiply by 1.5 then `| 0`, observed through a Proxy load
const A = new Proxy({}, { get(t, k) { return k; } });
function f(x) {
  // x * 1.5 always yields a Float64 with a fractional part or an out-of-int32
  // magnitude, so the `| 0` must use CheckedFloat64ToInt32 (never a provably
  // int32 no-op).  The Proxy trap returns the property key (the truncated
  // index) as a string, so a skipped check or a wrong truncation shows up as
  // a different string.
  return A[(x * 1.5) | 0];
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [
  0.5,
  -0.5,
  2147483648,
  -2147483649,
  2147483647,
  NaN,
  // extra boundary probes from the reference
  0, -0, Infinity, -Infinity,
  1.5, -1.5, 2, -2, 31, 32, 33, 63,
  4294967296, -4294967296, 4294967295.5,
  -2147483648, 2147483649, -2147483647.5, 2147483647.5
];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: fractional + huge fractional
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth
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