// TruncateFloat64ToWord32: &0xffffffff / Math.clz32 / Math.imul truncations, plus the
// truncated word32 consumed as an element-load index; results re-widened through exact
// double arithmetic so a wrongly-elided/misfolded truncation leaks fraction or high bits.
// Fixed operands cross the boundary seams: mask 0xffffffff (uint32 max), imul arg 65537 (2^16+1).
function f(x) {
  const a = [];
  for (let i = 0; i < 33; i++) a[i] = i + 0.5;   // PACKED_DOUBLE array, clz32 result (0..32) always in bounds
  const t = x & 0xffffffff;                      // ToInt32 surface -> TruncateFloat64ToWord32 on x
  const c = Math.clz32(x);                       // ToUint32 surface -> truncate(x) then Word32Clz
  const m = Math.imul(x, 65537);                 // truncate(x) x 0x10001, mod-2^32 wrap seam
  const L = a[c];                                // LOAD CONTEXT: truncated word32 used as index
  return (t * 0.25) + (m * 0.125) + (L * 0.5);   // widen all three: every term exact, so any
                                                 // leaked fraction/NaN/Inf/high-half diverges
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [-1.5, 0, -0, NaN, Infinity, -Infinity, 1.5,
                2147483647, 2147483647.5, 2147483648,
                -2147483648, -2147483648.5,
                4294967295, 4294967295.5, 4294967296];
%PrepareFunctionForOptimization(f);
// Warm on a fractional negative double and a huge integral double: bitwise/imul/clz32
// feedback becomes kNumber with Float64 representation (node really built, no Smi-only
// shortcut), the load stays in-bounds, and nothing later eagerly deopts.
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);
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