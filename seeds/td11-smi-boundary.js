// Tier-diff seed 11 - Smi/tagged boundary crossing (accumulator seam)
// Target: ChangeInt32ToTagged / CheckedSmiTagInt32 - sum crossing 2^30-1 (Smi
// ceiling under pointer compression) and 2^31 (int32 seam) must promote to
// exact doubles, never wrap or mistag
// Shape: large-step accumulator, n<=4 keeps interpreter runtime trivial
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(n) { let s = 0; for (let i = 0; i < n; i++) s = s + 1073741823; return s; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [0, 1, 2, 3, 4];   // sums: 0, 2^30-1, 2*2^30-2, 3*2^30-3, 4*2^30-4

%PrepareFunctionForOptimization(f);
f(INPUTS[1]); f(INPUTS[2]);
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[1]); f(INPUTS[1]); f(INPUTS[1]);
const after = []; for (const x of INPUTS) after.push(f(x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
