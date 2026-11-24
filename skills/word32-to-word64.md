# Word32 <-> Word64 Extension/Truncation (dirty high bits)

**Triggers**: `ChangeInt32ToInt64`, `ChangeUint32ToUint64`, `TruncateInt64ToInt32`, `BitcastWord32ToWord64`, `ChangeInt32ToInt64` on index paths

**Shared-code anchors**: `src/compiler/representation-change.cc`
(`GetWord64RepresentationOf`), `src/compiler/simplified-lowering.cc`
(Word64 index materialization), `src/compiler/backend/../riscv/code-generator-riscv.cc`
(arch elision judgments — the amplifier, not the cause)

## JS surfaces that produce these nodes

Pure-JS Word64 mostly lives behind BigInt and index math:
- `BigInt.asIntN(64, BigInt(x | 0))` / `BigInt.asUintN(64, BigInt(x >>> 0))`
  — the direct 32->64 extension front door
- `BigInt.asIntN(32, bigValue)` / `BigInt.asUintN(32, ...)` — 64->32 wrap
- Typed-array index arithmetic on big heaps: `ta[(i >>> 0) + base]`
- `DataView.getUint32(..., true)` results used as lengths/indices

## The hazard: extension elided on a wrong "already-extended" belief

x64 32-bit ops zero-extend implicitly; RISC-V `addw/sllw` SIGN-extend. If a
Word32 value with bit 31 set flows into a Word64 context where the high half
was assumed clean, x64 masks the mistake and RISC-V leaks `0xffffffff........`
— the flagship architecture-amplified representation bug. The 64->32
direction has the mirror hazard: truncation merged with an upstream shift/add
assuming high bits are don't-care.

## Complete working example

```javascript
// Target: ChangeInt32ToInt64 / ChangeUint32ToUint64 consistency via BigInt
function f(x) {
  return BigInt.asUintN(64, BigInt(x | 0)) === BigInt.asUintN(64, BigInt.asIntN(32, BigInt(x | 0))) &&
         BigInt.asIntN(32, BigInt(x >>> 0)) === BigInt(x | 0);
}
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }
const INPUTS = [-1, -2, 2147483647, -2147483648, 0, 1, 0x40000000];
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
```

Wrap-direction probe (64->32): `g = (b) => Number(BigInt.asIntN(32, b + (b << 32n)))`
fed `0x0000000180000000n`, `0xdeadbeef12345678n` — the low word must be the
only survivor.

## Boundary values that matter

- `-1` / `-2147483648` (sign-bit set Word32: sext vs zext diverge maximally)
- `2147483647`, `0x40000000` (just below/at interesting ranges)
- 64-bit values with nonzero high words: `0xdeadbeef12345678n`,
  `0x0000000180000000n`
- Index-shaped: `4294967295` used as a typed-array offset

## Common pitfalls

- BigInt literals end in `n`; mixing Number and BigInt throws — convert with
  `BigInt(x)` first.
- Printing only `Number(big)` truncates to double and hides low-word issues;
  compare full BigInts with `===`.
- A wrap result consumed only by `if (...)` may be dead-code-eliminated —
  fold it into the printed boolean like the example does.
