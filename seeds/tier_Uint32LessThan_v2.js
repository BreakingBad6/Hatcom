// Target: Uint32LessThan [P0] unsigned-compare — loop-trip-count context + array-length compare context
// Loop surface: for (let i = 0; (i >>> 0) < (x >>> 0); i++) — the unsigned compare decides the
// trip count; if lowering flips the kind to signed, a bound of -1 (0xffffffff) means "0 trips"
// instead of "capped 8", observable in the returned count. Length surface: (x >>> 0) < LEN.length
// — the JSArray length field is typed Unsigned32, forcing a Word32/Uint32LessThan lowering;
// bit-31-set operands order OPPOSITELY under the two kinds. The n >= 8 break is a runtime cap
// only (keeps interpreter <2s even for 0xffffffff bounds), not the compare under test.
const LEN = [7, 7, 7, 7];               // length 4: crosses the 4 boundary of the length compare
function f(x) {
  let n = 0;
  for (let i = 0; (i >>> 0) < (x >>> 0); i++) {   // Uint32LessThan (loop-condition context)
    n++;
    if (n >= 8) break;                            // trip cap, never the target node
  }
  const lenFlag = (x >>> 0) < LEN.length ? 1 : 0; // Uint32LessThan vs Unsigned32 length field
  return n * 100 + lenFlag;
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

// Every recipe boundary appears literally: -1, 1, 2147483647, -2147483648, -2147483649, 0
// (plus length/cap crossings 3, 4, 8 and representation probes 2147483648, 4294967295).
const INPUTS = [
  -1, 0, 1, 3, 4, 8,
  2147483647, 2147483648,
  -2147483648, -2147483649, 4294967295,
];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: bit-31-set negative + huge double shape
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");