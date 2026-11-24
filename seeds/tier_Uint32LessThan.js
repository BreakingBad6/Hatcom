// Target: Uint32LessThan [P0] unsigned-compare — guard-form load + bare (a>>>0)<(b>>>0)
// Guard surface: if ((x >>> 0) < 4) ARR[x >>> 0]  -> flipped kind becomes observable OOB.
// Bare surface: (x >>> 0) < (b >>> 0) — both operands Unsigned32 forces Word32 lowering
// to Uint32LessThan (avoids the Float64-compare pitfall of plain x < y on Smi feedback).
const ARR = [11, 22, 33, 44];
function f(x, b) {
  const i = x >>> 0;                    // Unsigned32
  const c = (i < (b >>> 0)) ? 1 : 0;    // Uint32LessThan (compare context)
  if (i < 4) return ARR[i] + c * 1000;  // Uint32LessThan guard + load context
  return c;
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

// Every recipe boundary appears literally, crossed operand x operand.
const INPUTS = [
  [-1, 1], [1, -1],
  [2147483647, -2147483648], [-2147483648, 2147483647],
  [-2147483649, 0], [0, -2147483649],
  [-1, -1], [0, 1], [1, 0],
  [2147483647, 1], [1, 2147483647],
  [-2147483649, -2147483648],
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0][0], INPUTS[0][1]);          // bit-31-set warmup (same shape as boundaries)
f(INPUTS[INPUTS.length - 1][0], INPUTS[INPUTS.length - 1][1]); // huge/double shape
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1])); // ground truth
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0][0], INPUTS[0][1]); f(INPUTS[0][0], INPUTS[0][1]); f(INPUTS[0][0], INPUTS[0][1]);
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1])); // optimized truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + show(INPUTS[i][0]) + "," + show(INPUTS[i][1]) + "]: " +
          show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");