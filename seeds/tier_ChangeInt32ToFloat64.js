// Target: ChangeInt32ToFloat64 [P0] — signed Word32 consumed as double via Int32Array load, (x|0)+0.5, and Math.imul into double math
const I32 = new Int32Array(1);   // signed view of the same 32 bits
const U32 = new Uint32Array(1);  // unsigned view of the same 32 bits

function f(x) {
  I32[0] = x;                        // ToInt32 store: 4294967295 -> -1 here
  U32[0] = x;                        // ToUint32 store: same bits, unsigned read
  const t  = (x | 0) + 0.5;          // (x|0) into double math -> ChangeInt32ToFloat64
  const si = I32[0] * 2.25 + 0.5;    // Int32Array load into double math (load context, not arithmetic on x)
  const ui = U32[0] * 1.5;           // sibling converter ChangeUint32ToFloat64 on identical bits
  const m  = Math.imul(x, x) + 0.5;  // imul result (Word32) into double math
  const c  = (x | 0) < (x >>> 0) ? 2.5 : -7.25; // compare lowering crosses BOTH converters
  return t + si + ui + m + c;        // result kept fully in double form, never re-truncated
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [-1, -2147483648, 2147483647, 4294967295, 0, 1];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[3]); f(INPUTS[1]);  // warm with boundary shapes: negative, huge, sign-bit pivot
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (Ignition)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);  // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // TurboFan truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");