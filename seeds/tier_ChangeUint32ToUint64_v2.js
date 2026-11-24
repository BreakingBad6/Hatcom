// ChangeUint32ToUint64 [P0]: zero-extension of a Uint32 (x >>> 0) into Word64 — attacked via high-half visibility.
const H = new Uint8Array(249);

function f(x) {
  const u = x >>> 0;                              // Uint32-typed Word32; bit31 set on the hot boundaries
  const wide = BigInt.asUintN(64, BigInt(u));     // ChangeUint32ToUint64 lives here: high 32 bits MUST be 0
  const hi = wide >> 32n;                         // shift context: a sign-extended leak reads 0xffffffffn
  const maskClean = (wide & 0xffffffff00000000n) === 0n;  // compare context on the high word only
  const mul = BigInt.asUintN(64, wide * 3n);      // arithmetic context: dirty high word survives the *3 wrap
  const idx = (u % 249) >>> 0;                    // unsigned index arithmetic (mod keeps it in bounds)
  H[idx] = (u ^ 0x5a) & 255;                      // element-access consumer: STORE through the Uint32 index
  const byte = BigInt(H[idx] | 0);                // read back: pure per-input (slot overwritten first)
  return mul ^ hi ^ byte ^ (maskClean ? 0n : 0xffffffffffffffffn);
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

// Every recipe boundary literally; crossed with shift/divisor/index edges (0,1,31,32,33,63)
// and representation twins: 2147483648 vs -2147483648 (same u32), 4294967296 vs 0, 0xffffffff vs -1.
const INPUTS = [-1, 4294967295, 2147483648, 0, 4294967294, 2147483647,
                -2147483648, 4294967296, 63, 33, 32, 31, 1];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);      // warmup: negative bit31-set + small (before-loop trains the rest)
const before = []; for (const x of INPUTS) before.push(f(x));   // ground truth (Ignition/Sparkplug)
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