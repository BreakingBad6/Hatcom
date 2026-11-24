// Target: ChangeInt32ToTagged — Word32 accumulator returned across the 31-bit Smi seam (2^30-1 .. 2^31)
function f(x) {
  let s = 0;
  // Word32 accumulator: 3*x can land just past 2^30-1 (Smi max) or wrap at the 2^31 int32 seam.
  // Returning the int32 forces ChangeInt32ToTagged: Smi iff in [-2^30, 2^30-1], else HeapNumber.
  for (let i = 0; i < 3; i++) s = (s + x) | 0;
  return s;
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  357913942,    // 3x = 1073741826: int32, but just above Smi max (2^30-1) -> HeapNumber
  715827883,    // 3x = 2147483649 -> wraps to -2147483647 (sign flip, below Smi min)
  1073741823,   // 2^30-1 as addend; 3x = 3221225469 -> wraps to -1073741827
  2147483647,   // 2^31-1 as addend; 3x = 6442450941 -> wraps to 2147483645 (still > Smi max)
  0,
  -0,           // 0 + -0 = +0: normalisation probe (show() keeps -0 distinct)
  357913941,    // 3x = 1073741823 exactly = Smi max (last Smi, not HeapNumber)
  357913940,    // 3x = 1073741820: deepest in-range multiple below the seam
  -357913941,   // 3x = -1073741823: just inside Smi min
  -357913942,   // 3x = -1073741826: just below Smi min -> HeapNumber
  -715827883,   // 3x = -2147483649 -> wraps to +2147483647 (sign flip across int32 seam)
  -1073741824,  // Smi min as addend; 3x = -3221225472 -> wraps to 1073741824 (just above Smi max)
  -2147483648   // int32 min as addend; 3x = -6442450944 -> wraps to -2147483648
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // large-positive / large-negative warmup
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing / first deopts
const after = []; for (const x of INPUTS) after.push(f(x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");