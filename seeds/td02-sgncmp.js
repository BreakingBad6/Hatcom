// Tier-diff oracle validation seed 02 - signed vs unsigned comparison
// Target: ChangeInt32ToFloat64 vs ChangeUint32ToFloat64 divergence
// Shape: (x|0) < (x>>>0) must be true for negative x in both tiers
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return (x | 0) < (x >>> 0); }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }

const INPUTS = [-1, -2, -2147483648, 0, 5, 2147483647, -2147483649];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[3]);
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);
const after = []; for (const x of INPUTS) after.push(f(x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
