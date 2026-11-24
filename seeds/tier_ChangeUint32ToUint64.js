// ChangeUint32ToUint64 [P0]: zero-extension of `x >>> 0` into Word64 — probed via
// BigInt.asUintN(64, BigInt(u)) (front door) plus unsigned index arithmetic feeding
// typed-array element access (load context); xor folds everything so high halves stay hot.
const TA = new Uint8Array(32);
for (let i = 0; i < 32; i++) TA[i] = (i * 7 + 3) & 255;  // deterministic pattern

function f(x) {
  const u = x >>> 0;                              // Uint32-typed Word32 (feedback trained on Number)
  const a = BigInt.asUintN(64, BigInt(u));        // ChangeUint32ToUint64 -> full 64-bit BigInt
  const b = BigInt.asUintN(64, BigInt(u >>> 3));  // second zext after unsigned shift (arithmetic context)
  const idx = ((u >>> 5) & 31) >>> 0;             // unsigned index arithmetic, always in bounds
  const c = BigInt(TA[idx] | 0);                  // load consumer of the Uint32 index
  return a ^ b ^ c;                               // xor: any dirty/sign-extended high half flips everything
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [4294967295, 2147483648, -2147483648, 2147483647, 4294967294,
                4294967296, 63, 33, 32, 31, 1, 0, -1];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: bit31-set huge + negative (same shape as boundaries)
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (Ignition/Sparkplug)
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);        // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // optimized truth (TurboFan)

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");