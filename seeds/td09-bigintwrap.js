// Tier-diff oracle validation seed 09 - BigInt 32<->64 wrap consistency
// Target: ChangeInt32ToInt64 / TruncateInt64ToInt32 front door via BigInt
//         asUintN(32, int32(x)) === uint32(x) and asIntN(32, uint32(x)) === int32(x)
// Shape: sign/zero extension mismatch in 32<->64 bit conversions
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x) {
  return BigInt.asUintN(32, BigInt(x | 0)) === BigInt(x >>> 0) &&
         BigInt.asIntN(32, BigInt(x >>> 0)) === BigInt(x | 0);
}
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }

const INPUTS = [-1, -2, 2147483647, -2147483648, 0, 1];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[4]);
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
