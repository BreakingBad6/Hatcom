// CheckMaps [P0] map-kind-confusion: shared array elements-kind mutation
// PACKED_DOUBLE -> PACKED_ELEMENTS after %OptimizeFunctionOnNextCall; the
// arr[0] load is the guarded CheckMaps surface.  This is deliberately an
// elements-kind / array-map probe rather than the prior named-property
// in-object offset probe.

const A = [1.5]; // starts PACKED_DOUBLE

function f(x, arr) {
  // arr[0] requires a CheckMaps on arr's map (elements kind included).
  // Multiplication by x preserves -0/NaN and keeps the boundary value live.
  return arr[0] * x;
}

function show(v) {
  return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v));
}

// Every recipe boundary literally present, paired with the shared array.
const INPUTS = [
  [1, A],
  [1.5, A],
  [-0, A],
  [NaN, A],
  [1073741823, A],
  [2147483648, A],
  [4294967295, A],
  [4294967296.5, A],
  [0, A]
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0][0], INPUTS[0][1]);
f(INPUTS[INPUTS.length - 1][0], INPUTS[INPUTS.length - 1][1]);
// Extra warmup with the full value shapes so no eager deopt hides divergence.
f(INPUTS[2][0], INPUTS[2][1]); // -0
f(INPUTS[3][0], INPUTS[3][1]); // NaN
f(INPUTS[5][0], INPUTS[5][1]); // 2^31
f(INPUTS[7][0], INPUTS[7][1]); // 4294967296.5

const before = [];
for (const p of INPUTS) before.push(f(p[0], p[1]));

%OptimizeFunctionOnNextCall(f);
f(INPUTS[0][0], INPUTS[0][1]);
f(INPUTS[0][0], INPUTS[0][1]);
f(INPUTS[0][0], INPUTS[0][1]);

// Post-optimization map-kind mutation: PACKED_DOUBLE -> PACKED_ELEMENTS.
// A[0] is still semantically 1.5 (now boxed as a HeapNumber).  A stale or
// eliminated CheckMaps would keep the raw-double load and reinterpret the
// tagged HeapNumber pointer as a double.
A[1] = { sentinel: 1234.5 };

const after = [];
for (const p of INPUTS) after.push(f(p[0], p[1]));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++) {
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i][0]) + ": " +
          show(before[i]) + " != " + show(after[i]));
    bad++;
  }
}
print(bad ? "SUSPECT(" + bad + ")" : "ok");