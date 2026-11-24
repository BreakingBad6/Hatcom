// Target: ChangeUint32ToFloat64 [P0] word32-to-float64 — Uint32Array load + (x >>> 0) into double math, Int32Array sibling as contrast
const U = new Uint32Array(1);
const I = new Int32Array(1);
function f(x) {
  U[0] = x;                                        // ToUint32(x): same bits land in both arrays
  I[0] = x;                                        // same bits, signed interpretation
  const du = U[0] * 1.5 + 0.25;                    // load typed Unsigned32 consumed as double => ChangeUint32ToFloat64 (target)
  const di = I[0] * 2.5 + 0.75;                    // signed sibling: any converter mix-up flips the high bit's sign
  const dw = (x >>> 0) * 3.5 + 0.125;              // >>> gives Unsigned32 word32; *3.5 forces unsigned->float64 (elision probe)
  const hi = (x | 0) < (x >>> 0) ? 0.125 : 0.0625; // compare surface: bit31 discriminator, kept in double form
  return du + di + dw + hi;                        // distinct weights (1.5/2.5/3.5) so converter errors cannot cancel
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [
  -1, -2, -2147483648, -2147483647,               // 0xffffffff, 0xfffffffe, sign-bit pivot 0x80000000, pivot-1
  0, 1, 2, 31, 32, 33, 63,                        // zero/identity/shift-edge crossings
  2147483647, 2147483648, 4294967294, 4294967295  // int32 max, 2^31, 2^32-2, 2^32-1 range ends
];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);        // warm with negative and huge (same shape as boundaries)
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth: Ignition/Sparkplug
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);          // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));    // TurboFan truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");