// Target: CheckedUint32Bounds — mask-seam index (i & 3) - 1 at the -1 edge
const A = [10, 11, 12, 13, 14, 15, 16, 17];

function f(x) {
  const i = x | 0;
  // Each masked access is provably in-bounds; the last one is not.
  const a = A[i & 3];                 // (i | 0) & 3 surface
  const b = A[(i + 1) & 7];           // length-seam surface, masked back
  const c = A[(i >>> 0) & 7];         // uint32 index surface, masked back
  const d = A[(i & 3) - 1];           // can be -1: CheckedUint32Bounds must stay
  let r = 0;
  r = (r << 1) | (a === undefined ? 0 : 1);
  r = (r << 1) | (b === undefined ? 0 : 1);
  r = (r << 1) | (c === undefined ? 0 : 1);
  r = (r << 1) | (d === undefined ? 0 : 1);
  return r;
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

// First six are benign for d; last four have (i & 3) == 0, so d hits index -1.
const INPUTS = [
  -2147483647, 3, -1, 2147483647, 2147483649, -2147483649,
  0, -4, 4, 2147483648,
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);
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