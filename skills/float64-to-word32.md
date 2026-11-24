# Float64 -> Word32 Truncation (checked and unchecked boundaries)

**Triggers**: `TruncateFloat64ToWord32`, `TruncateFloat64ToInt32`, `CheckedFloat64ToInt32`, `TruncateFloat64ToUint32`

**Shared-code anchors**: `src/compiler/representation-change.cc`
(`GetWord32RepresentationOf`, `CheckedFloat64ToInt32` deopt paths),
`src/compiler/machine-operator-reducer.cc` (truncate-of-truncate and
truncate-of-constant folds)

## JS surfaces that produce these nodes

- `x | 0`, `x >>> 0`, `x << 0`, `x & 0xffffffff` — ToInt32/ToUint32 paths
- Array indexing with a double key: `a[x]` where feedback is double
- `Math.imul(x, 1)`, `Math.clz32(x)` (does its own ToUint32)
- Shift amounts: `(a << x)` — x is truncated to Word32 then masked

## The hazard: the optimizer assumes "already integral"

If the typer proves a double is already an exact int32 (e.g. it came from
int32 arithmetic), lowering replaces the truncation with a no-op. Wrong range
proof -> the raw double bits / high half leak through. The checked variant
(`CheckedFloat64ToInt32`) must DEOPT on out-of-int32-range or fractional
input; a wrong typer range skips the check. Also: `-0`, `NaN`, `Infinity`
have their own ToInt32 clauses (all -> 0) — buggy constant-folding of the
truncation gets these wrong.

## Complete working example

```javascript
// Target: TruncateFloat64ToWord32 boundary behavior after optimization
function f(x) { return (x | 0) >>> 0; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [0, -0, NaN, Infinity, -Infinity, 2147483648, 4294967296,
                -2147483649, 1.5, -1.5, 4294967295.5];
%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[8]);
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

Sharper variant for the checked node: build a function whose feedback is
small ints (`x + 1 | 0` warmed on 0..100), then feed `2^31` — the optimized
code must deopt or switch to double, never wrap silently.

## Boundary values that matter

- `-0` (truncates to 0, but check -0 isn't propagated where 0 is expected)
- `NaN`, `Infinity`, `-Infinity` (clause-defined results, fold-prone)
- `2147483647.5`, `2147483648`, `-2147483648.5`, `-2147483649` (range edges)
- `4294967295.5`, `4294967296`, `4294967297` (uint32 wrap edges)
- `0.5`, `1.5`, `-0.5` (fractional discard)

## Common pitfalls

- `x|0` twice in a row folds; keep ONE truncation and consume as double.
- Feeding integer literals only — then feedback is Smi and the node never
  appears; warm with at least one non-integral double.
- Printing the truncated value with `print` is fine, but distinguishing
  `-0` needs `Object.is` (the `show` helper).
