// Target: ChangeUint32ToFloat64 [P0] word32-to-float64 — unsigned shifts (>>>0, >>>16) into div/mul/mod/sqrt/max/non-integral-double-compare consumers
function f(x) {
  const u = x >>> 0;                          // Unsigned32 word32: the node's home
  const h = x >>> 16;                         // shifted unsigned: bit31 moves to bit15, different bits reach the converter
  const a = u / 7.3;                          // Float64Div consumer -> ChangeUint32ToFloat64(u)
  const b = h * 2.75 + 0.5;                   // Float64Mul on the shifted copy (its own conversion)
  const c = u < 2147483647.5 ? 1.25 : 0.75;   // non-integral double threshold: compare must lower in float64
  const d = Math.max(u, 0.125) * 1e-3;        // Float64Max consumer: a sign-flipped u collapses to 0.125
  const e = Math.sqrt(u) * 1e-6;              // Float64Sqrt consumer: a sign-flipped u yields NaN
  const g = (u + 0.5) % 6.5;                  // canonical +0.5 surface kept in double form via Float64Mod
  return a + b + c + d + e + g;               // distinct weights; a converter error cannot cancel across /,*,%,sqrt
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [
  -1, -2, -3.5, -65535, -65536, -2147483647, -2147483648,  // 0xffffffff..0x80000000: sign-bit half, incl. pivot
  0, 1, 2.5, 15, 16, 31, 32, 33, 63, 64,                    // zero/identity/shift edges crossing 15/16, 31/32/33, 63
  32767, 32768, 65535, 65536, 1073741824,                   // >>>16 output edges (bit15) and bit30 input
  2147483646, 2147483647, 2147483648, 2147483649,           // int32 max, 2^31 pivot, 2^31+1
  3221225472, 4294967294, 4294967295                        // high quarter (0xc0000000), uint32 range ends
];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[2]); f(INPUTS[6]); f(INPUTS[INPUTS.length - 1]); // warm: negative, fractional, pivot, huge
const before = []; for (const x of INPUTS) before.push(f(x));           // ground truth (Ignition semantics)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);                                // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));             // TurboFan truth
let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");