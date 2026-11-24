// Tier-diff adjudication seed 10 - BCE underflow (harvested from regress-bce-underflow.js)
// Target: CheckedUint32Bounds - i - (-0x80000000) underflow poisoning check elimination on a[x - 0]
// Shape: multi-access expression + branch-split warmup/attack (2015 regression test)
// Suspicion: V8 15.4 DebugPrint shows non-canonical NaN payload 0xfffefffffff6ffff in BOTH
// tier configs - this seed adjudicates semantically: interpreter must yield NaN, any other
// optimized-run value/bit-pattern is a live OOB finding.
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f2(a, c, x, i, d) { return a[x + c] + a[x - 0] + a[i - d]; }
function f(a, i, bool) {
  if (bool) return f2(a, 0x7fffffff, i, i, -0x80000000);
  return f2(a, -3, 4, i, 0);
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const A = [0, 1, 2, 3, 4];
const INPUTS = [-0x7fffffff, -0x7ffffffe, -2147483648, -1, 0, 1];

%PrepareFunctionForOptimization(f);
f(A, 0, false); f(A, 0, false); f(A, 0, false);   // benign branch shapes feedback
const before = []; for (const x of INPUTS) before.push(f(A, x, true));
%OptimizeFunctionOnNextCall(f);
f(A, 0, false); f(A, 0, false); f(A, 0, false);
const after = []; for (const x of INPUTS) after.push(f(A, x, true));

let bad = 0;
for (let k = 0; k < INPUTS.length; k++)
  if (!Object.is(before[k], after[k])) {
    print("TIER-DIFF " + show(INPUTS[k]) + ": " + show(before[k]) + " != " + show(after[k]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
