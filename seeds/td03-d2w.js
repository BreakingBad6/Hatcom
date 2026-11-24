// Tier-diff oracle validation seed 03 - double-to-word32 truncation boundaries
// Target: TruncateFloat64ToWord32 - -0/NaN/Inf, +/-2^31, +/-2^32 wrap edges
// Shape: (x|0)>>>0 must agree across tiers on every ToUint32 boundary value
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) { return (x | 0) >>> 0; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [0, -0, NaN, Infinity, -Infinity, 2147483648, 4294967296,
                -2147483649, 1.5, -1.5, 4294967295.5];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[8]);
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
