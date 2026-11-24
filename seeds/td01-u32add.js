// Tier-diff oracle validation seed 01 - unsigned-to-double representation
// Target: ChangeUint32ToFloat64 - (x>>>0) must zero-extend, not sign-extend
// Shape: classic Word32 unsigned reinterpretation bug (returns negative on miscompile)
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return (x >>> 0) + 0.5; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [-1, -2147483648, 2147483647, 4294967295, 2147483648, 0, 1];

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
