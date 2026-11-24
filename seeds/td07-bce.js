// Tier-diff oracle validation seed 07 - bounds-check elimination + escape analysis
// Target: typer domain of (i|0)&3 must keep the load in-bounds after optimization
// Shape: historical BCE/typer OOB class (elided check + wrong range = OOB read)
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(i) { const a = [10, 20, 30, 40]; return a[(i | 0) & 3]; }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }

const INPUTS = [0, 1, 2, 3, -1, -4, 4, 7, 2147483649, -2147483649, 0.9, -0.9];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[1]);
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
