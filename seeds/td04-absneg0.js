// Tier-diff oracle validation seed 04 - negative zero propagation
// Target: Math.abs must not keep the sign of -0 (1/|x| distinguishes it)
// Shape: historical Math.abs/-0 miscompile class
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return 1 / Math.abs(x); }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [-0, 0, -1, 1, -0.5, 0.5, -Infinity, Infinity];

%PrepareFunctionForOptimization(f);
f(INPUTS[2]); f(INPUTS[3]);
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[2]); f(INPUTS[2]); f(INPUTS[2]);
const after = []; for (const x of INPUTS) after.push(f(x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
