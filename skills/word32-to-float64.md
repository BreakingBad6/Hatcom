# Word32 -> Float64 Conversion (sign-sensitive representation change)

**Triggers**: `ChangeUint32ToFloat64`, `ChangeInt32ToFloat64`, `Uint32ToFloat64`, `Int32ToFloat64`

**Shared-code anchors**: `src/compiler/representation-change.cc` (`GetFloat64RepresentationOf`),
`src/compiler/simplified-lowering.cc` (representation selection for NumberAdd/NumberEqual inputs),
`src/compiler/typer.cc` (range of `>>>`/`|` results)

## JS surfaces that produce these nodes

- `(x >>> 0) + 0.5` / `(x >>> 0) * 1.1` — unsigned Word32 consumed as double
- `(x | 0) + 0.5` — signed Word32 consumed as double
- Reading `Uint32Array` vs `Int32Array` elements into double arithmetic (same
  bits, opposite interpretation — the cleanest sext/zext probe pair)
- Comparisons: `(x | 0) < (x >>> 0)` lowers through BOTH converters

## The hazard: signed vs unsigned interpretation of the high bit

A Word32 with bit 31 set is either -2^31..-1 (signed) or 2^31..2^31-1
(unsigned). SimplifiedLowering picks the converter from its believed TYPE
RANGE. If the typer proves "non-negative" (e.g. after `>>> 0`) but lowering
emits the signed converter (or vice versa), values >= 2^31 come out negative —
and on RISC-V the hardware sign of `fcvt.d.w` vs `fcvt.d.wu` differs from
x64's implicit conventions, amplifying any wrong choice.

## Complete working example

```javascript
// Target: ChangeUint32ToFloat64 vs ChangeInt32ToFloat64 divergence
function f(x) { return (x >>> 0) + 0.5; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [-1, -2, -2147483648, 2147483647, 4294967295, 0, 1];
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
```

Sharpen it: run the same INPUTS through an `Int32Array` and a `Uint32Array`,
add both to a double, and print — the two loads share bits, so any converter
mix-up shows immediately.

## Boundary values that matter

- `-1` (0xffffffff): unsigned 4294967295 vs signed -1
- `-2147483648` (0x80000000): the sign-bit pivot
- `2147483647`, `4294967295`: range ends
- Values arriving from a bitwise op right before conversion (tests the
  "already converted?" elision judgment)

## Common pitfalls

- Printing only `x|0` after the fact re-truncates and HIDES the bug — keep
  the result in double form (`+0.5`, `*1.5`, compare with a double).
- Warming up with only small positives types the feedback as Smi and may
  deopt on the first boundary value, masking everything — warm with the same
  shape as the boundaries.
- Constant-folded literals don't produce the node; route values through
  parameters.
