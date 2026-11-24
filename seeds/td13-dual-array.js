// Tier-diff seed 13 - Int32Array/Uint32Array dual-load converter probe
// Target: ChangeInt32ToFloat64 vs ChangeUint32ToFloat64 - same bits, opposite
// interpretation; mixed converter shows as sign-flipped sums
// Shape: I32[k] + U32[k] + 0.5 must stay in double domain (a wrap or
// int32-add here is a spec violation: JS + on doubles never wraps)
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

const I32 = new Int32Array([-1, -2147483648, 2147483647, 42]);
const U32 = new Uint32Array([-1, -2147483648, 2147483647, 42]);
function f(k) { return I32[k] + U32[k] + 0.5; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [0, 1, 2, 3];
// expected: -1+4294967295+0.5, -2147483648+2147483648+0.5, 2*2147483647+0.5, 84.5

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
