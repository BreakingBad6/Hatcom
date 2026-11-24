# Signed vs Unsigned Comparison Divergence

**Triggers**: `Uint32LessThan`, `Int32LessThan`, `Uint32LessThanOrEqual`, `NumberLessThan`, `SpeculativeNumberLessThan`

**Shared-code anchors**: `src/compiler/simplified-lowering.cc` (comparison
representation selection), `src/compiler/typer.cc` (`OperationTyper`
comparison typing), `src/compiler/machine-operator-reducer.cc` (compare
folds)

## JS surfaces that produce these nodes

- `(a >>> 0) < (b >>> 0)` — both sides unsigned
- `(x | 0) < (x >>> 0)` — the same value through both converters; true iff
  bit 31 set
- Index-range checks: `if (i >>> 0 < len)` guarding element access
- String/length comparisons after length arithmetic (lengths are uint32)

## The hazard: comparison KIND picked from a wrong range

`<` on Word32 operands lowers to either Int32LessThan or Uint32LessThan,
chosen purely from the typer's believed ranges. If the range says
"non-negative" but a boundary value has bit 31 set (unsigned huge, signed
negative), the two kinds order OPPOSITELY: `-1 < 1` signed, but
`0xffffffff > 1` unsigned. A mis-typed operand flips the comparison — and
downstream, a flipped guard can enable an OOB access. x64 `cmp` + condition
vs RISC-V `slt/sltu` selection amplifies any wrong choice on RISC-V.

## Complete working example

```javascript
// Target: Uint32LessThan vs Int32LessThan kind selection
function f(x) { return (x | 0) < (x >>> 0); }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }
const INPUTS = [-1, -2, -2147483648, 0, 1, 5, 2147483647, -2147483649];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[3]);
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

Pair form for binary comparisons: `INPUTS = [[-1, 1], [1, -1], [2147483647, -2147483648], [0xffffffff, 0], [1073741824, -1073741824]]`
through `g = (a, b) => (a >>> 0) < (b >>> 0)`.

Guard-form variant (highest impact): wrap the comparison in an if that
indexes an array — `if ((i >>> 0) < 4) return a[i]` with `i = -1` — so a
flipped kind becomes an observable OOB (`undefined`) instead of a bare
boolean.

## Boundary values that matter

- Any pair where exactly one side has bit 31 set: `(-1, 1)`, `(1, -1)`
- `(2147483647, -2147483648)` — both extremes, opposite kinds
- `-2147483649` (double that wraps to `2147483647` via |0 — range lies)
- Guard lengths: `4`, `0xffffffff` as the bound

## Common pitfalls

- A bare `x < y` on Smi feedback may lower to Float64 compare and skip the
  Word32 path entirely — force Word32 with `|0`/`>>>0` on BOTH operands.
- Boolean results print fine, but the guard-form needs the element access to
  be reachable (not folded away).
- Warm with bit-31-set values too, or the first boundary input deopts and
  hides the divergence.
