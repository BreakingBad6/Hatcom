// Tier-diff oracle validation seed 05 - Math.round -0 and half boundaries
// Target: Float64Round / -0 preservation on half values (round(-0.5) === -0)
// Shape: historical rounding/-0 miscompile class
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return Math.round(x); }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [-0.4, -0.5, 0.4, 0.5, -0, 2.5, -2.5, 2147483646.5, -2147483648.5];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[2]);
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
