// CheckSmi: stale Smi feedback for `x + 1`, probed by HeapNumbers captured in INPUTS.
const MODE = { fast: true };

function f(x) {
  // Slow path is the interpreter ground truth while the before-loop sweeps
  // every boundary; it deliberately does not execute the target add.
  if (!MODE.fast) return x - (-1);
  let y = x + 1;   // CheckSmi(x) / Smi-add target
  return y;
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [1, 1.5, -0, NaN, 2147483648, 4294967295, 4294967296.5, 1073741823, 0];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warm target add on Smi only
MODE.fast = false;
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth
MODE.fast = true;
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized target

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");