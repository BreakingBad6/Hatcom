// TruncateFloat64ToWord32: |0 / >>>0 / shift-amount truncations, results consumed as Float64 so a wrongly-elided truncation leaks the fraction
function f(x) {
  const t = x | 0;         // ToInt32 surface -> TruncateFloat64ToWord32
  const u = x >>> 0;       // ToUint32 surface -> TruncateFloat64ToWord32 (+ ChangeUint32ToFloat64)
  const s = 3 << x;        // shift-amount surface -> truncate(x) then & 31
  // Re-widen the word32 results to Float64: if TurboFan elides a truncation
  // because it "knows" x is already integral, the fraction/NaN/Inf/high bits
  // leak straight through into an exactly-representable double sum.
  return (t + 0.25) + u + s;
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [0, -0, NaN, Infinity, -Infinity, 0.5, -0.5, 1.5,
                2147483647, 2147483647.5, 2147483648,
                -2147483648, -2147483648.5, -2147483649,
                4294967295, 4294967295.5, 4294967296, 4294967297, -1.5];
%PrepareFunctionForOptimization(f);
// Warm on 0 (Smi) and -1.5 (fractional negative double): bitop feedback becomes
// Number with Float64 representation, so the truncation node is really built
// (Smi-only warmup would never produce it) and nothing later eagerly deopts.
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);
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