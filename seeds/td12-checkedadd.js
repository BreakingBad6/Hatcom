// Tier-diff seed 12 - checked int32 addition at the 2^31 seam
// Target: CheckedInt32Add / SpeculativeSafeIntegerAdd - pair sums crossing
// int32 must deopt-or-double to 2147483648, never wrap to -2147483648
// Shape: pair-list form, warmup strictly in small-int domain
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(a, b) { return a + b; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [
  [2147483647, 1], [-2147483648, -1], [1073741823, 1073741824],
  [-1, 2147483647], [2147483646, 2], [-2147483647, -2], [0, 0],
];

%PrepareFunctionForOptimization(f);
f(10, 20); f(1000, 2000);
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1]));
%OptimizeFunctionOnNextCall(f);
f(10, 20); f(10, 20); f(10, 20);
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1]));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + INPUTS[i] + "]: " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
