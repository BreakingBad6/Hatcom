// CheckSmi: a Smi-typed local doubles itself (`s = s + s; return s + x`) under
// stale SignedSmall feedback; a HeapNumber double with an integer value
// (2^31, 2^32), plus 1.5 / NaN / -0, reaches the int32 add at the seam.
// Doubling preserves -0 (-0 + -0 == -0), so a truncating elision is visible.
// Note 4294967296.5 rounds to the double 4294967296 (prints without the .5).

let FAST = true;   // mutated after warmup, so the branch can never be folded

function ref(x) {
  // Same expression, but this site is only ever reached by the unoptimized
  // before-loop, which also feeds it HeapNumbers, so its add feedback is
  // generic Number -> it is exact interpreter ground truth for every input.
  let s = x;
  s = s + s;
  return s + x;
}

function f(x) {
  if (!FAST) return ref(x);   // interpreter arm of the very same expression
  let s = x;                  // Smi-typed local: stale SignedSmall feedback
  s = s + s;                  // CheckSmi(s) + Int32Add. Smi+Smi always fits
                              // int32, so the overflow check is elided too.
  return s + x;               // second SmiAdd on the int32-typed local
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [1, 2147483648, -0, 1.5, NaN, 4294967295, 4294967296.5, 1073741823, 0];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);   // Smi warmup: 1 and 0
f(357913941); f(-357913940);                  // large-magnitude Smi shape:
                                              // 3x stays inside Smi/int32 so
                                              // both add sites keep kSignedSmall
FAST = false;
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth
FAST = true;
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);     // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");