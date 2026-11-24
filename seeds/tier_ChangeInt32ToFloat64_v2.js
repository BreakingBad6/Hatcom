// Target: ChangeInt32ToFloat64 [P0] — signed Word32 -> double via Math.imul(a,b) multiply, ~a divide, (a<<5|0)+0.5 add, and (b|0)<=0.75 double-threshold compare, operands crossed pairwise
function f(a, b) {
  const m = Math.imul(a, b) * 0.5;          // imul Word32 consumed as double (multiply context)
  const n = (~a) / 3.5;                     // bitwise-NOT (Signed32) consumed as double (divide context)
  const s = ((a << 5) | 0) + 0.5;           // shift result consumed as double (+0.5 context)
  const c = (b | 0) <= 0.75 ? 1.5 : -1.5;   // int32 vs non-Smi double threshold (compare context)
  return m + n + s + c;                     // result kept fully in double form, never re-truncated
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const E = [-1, -2147483648, 2147483647, 4294967295, 0, 1];  // every recipe boundary, literally
const INPUTS = [];
for (const a of E) for (const b of E) INPUTS.push([a, b]);  // full operand x edge-set crossing (36 pairs)

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[8]); f(INPUTS[INPUTS.length - 1]);   // warm with boundary shapes: neg x neg, pivot x max, 0 x 1
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1]));   // ground truth (Ignition)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);                   // absorb compilation timing
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1]));      // optimized truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + show(INPUTS[i][0]) + "," + show(INPUTS[i][1]) + "]: " +
          show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");