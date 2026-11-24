// Tier-diff seed 15 - 64->32 wrap with dirty high words (BigInt)
// Target: TruncateInt64ToInt32 - wrap must survive only the low 32 bits even
// when upstream shift/add leaves nonzero high words the optimizer may assume
// are don't-care
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(b) { return Number(BigInt.asIntN(32, b + (b << 32n))); }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [0xdeadbeef12345678n, 0x0000000180000000n, 0xffffffffn,
                -1n, 0x7fffffff00000001n];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[2]);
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
