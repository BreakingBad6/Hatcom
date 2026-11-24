// Tier-diff seed 14 - guard-form unsigned comparison (OOB observable)
// Target: Uint32LessThan kind selection - if ((i >>> 0) < 4) must use the
// UNSIGNED compare; a flipped (signed) kind lets negative i through the guard
// and the OOB read shows as undefined vs the -1 sentinel
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

const A = [10, 20, 30, 40];
function f(i) { if ((i >>> 0) < 4) return A[i]; return -1; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [-1, -2, 0, 3, 4, -4, 2147483649];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[3]);      // warm with a negative AND an in-bounds value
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
