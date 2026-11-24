// Tier-diff oracle validation seed 08 - int32 multiply wrap into double
// Target: Math.imul overflow wrap -> ChangeInt32ToFloat64 on the print path
// Shape: Word32 multiply wrap feeding double conversion (INT32_MIN sign edge)
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return Math.imul(x, x); }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [0, 1, -1, 65536, -65536, 46341, 2147483647, -2147483648];

%PrepareFunctionForOptimization(f);
f(INPUTS[3]); f(INPUTS[4]);
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[3]); f(INPUTS[3]); f(INPUTS[3]);
const after = []; for (const x of INPUTS) after.push(f(x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
