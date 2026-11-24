// Target: ChangeInt32ToTagged — (x*3)|0 across the 31-bit Smi seam, stored through a global tagged array push/load
const out = [null]; // PACKED_ELEMENTS: tagged store, no Smi/double element-kind shortcut
function f(x) {
  const v = (x * 3) | 0;       // Word32 result; may be outside [-2^30, 2^30-1]
  out.push(v);                 // tagged store -> ChangeInt32ToTagged
  return out[out.length - 1];  // tagged load of the just-stored value
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [
  357913942,    // required: 3x = 1073741826, just above Smi max
  715827883,    // required: 3x wraps to -2147483647, below Smi min
  1073741823,   // required: 3x wraps to -1073741827
  2147483647,   // required: 3x wraps to 2147483645
  0,
  1,
  -1,
  357913941,    // 3x = 1073741823 = Smi max
  -357913942,   // 3x = -1073741826, just below Smi min
  -715827883,   // 3x wraps to 2147483647
  1073741824,   // 3x wraps to -1073741824 = Smi min
  -1073741824,  // 3x wraps to 1073741824, just above Smi max
  2147483648,   // double input; 3x truncates to -2147483648
  -2147483648   // 3x wraps to -2147483648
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