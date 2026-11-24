# Checked Arithmetic & Deopt Boundaries (int32 overflow paths)

**Triggers**: `CheckedInt32Add`, `CheckedInt32Sub`, `CheckedInt32Mul`, `CheckedUint32Bounds`, `CheckedUint32ToInt32`, `SpeculativeNumberAdd`, `SpeculativeSafeIntegerAdd`

**Shared-code anchors**: `src/compiler/simplified-lowering.cc` (UseInfo /
checked op selection), `src/compiler/typer.cc` (`OperationTyper::NumberAdd`
ranges), `src/compiler/machine-operator-reducer.cc` (post-lowering folds)

## JS surfaces that produce these nodes

- `a + b`, `a - b`, `a * b` with Smi/int32-shaped warmup feedback, then
  boundary operands that overflow int32 (must deopt to double, never wrap)
- Index math feeding element access: `a[i]`, `a[i + k]` — the bounds check
  (`CheckedUint32Bounds`) consumes the SAME typer range
- Mixed feedback: warm with small ints, then doubles, then huge doubles
- `Math.abs(INT32_MIN)`, `Math.min/max` at edges

## The hazard: range arithmetic that forgets a corner

The typer computes result ranges (`[-2^31, 2^31-1]` etc.) and lowering picks
checked vs unchecked ops accordingly. Classic bug shapes: `(-x)` range
missing INT32_MIN; `(x|0) + 1` assumed non-negative; multiplication range
forgetting `INT32_MIN * -1`; bounds-check elimination from a wrong `& 3`
range. A skipped check means silent wrap where the spec requires a double —
or a kept check that fires on legal values (deopt loop, value divergence).

## Complete working example

```javascript
// Target: CheckedInt32Add / SpeculativeSafeIntegerAdd at the 2^31 seam
function f(a, b) { return a + b; }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }
const INPUTS = [
  [2147483647, 1], [-2147483648, -1], [1073741823, 1073741824],
  [-1, 2147483647], [2147483646, 2], [-2147483647, -2], [0, 0],
];
%PrepareFunctionForOptimization(f);
f(10, 20); f(1000, 2000);
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1]));
%OptimizeFunctionOnNextCall(f);
f(10, 20); f(10, 20); f(10, 20);
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1]));
let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + INPUTS[i] + "]: " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
```

(The correct answer for the first pair is `2147483648` as a DOUBLE — if the
optimized code returns `-2147483648`, a checked op was wrongly skipped.)

Bounds-check variant: `g = (a, i) => a[(i | 0) & 3]` with `i` boundaries
`0,3,-1,-4,4,2147483649,-2147483649` — any OOB read shows as `undefined` vs
a number in `after`.

## Boundary values that matter

- Pairs straddling the seam: `(2^31-1, 1)`, `(-2^31, -1)`, `(2^30, 2^30)`
- `INT32_MIN * -1`-shaped products, `0xffffffff * 2`
- Index masks `& 3`, `& 15` fed negative and > range operands
- `Math.abs(-2147483648)`, `Math.min(-0, 0)`

## Harvested pattern: BCE underflow (from regress-bce-underflow.js, V8 2015)

The 2015 original attacks bounds-check RANGE ANALYSIS, not the check itself:
one index term's range computation underflows int32 (`i - (-0x80000000)` —
subtracting INT32_MIN wraps the analyzer) and the poisoned ranges then
justify eliminating the check on a LATER term (`a[x - 0]`, the identity BCE
loves to elide). Two reusable tricks:

1. **Multi-access single expression**: `a[x + c] + a[x - 0] + a[i - d]` —
   the wrong ranges must poison a NEIGHBORING access, so put several in one
   expression sharing variables.
2. **Branch-split warmup/attack**: warm through a benign branch (all-small
   constants) to shape feedback and typer ranges; after
   `%OptimizeFunctionOnNextCall`, attack through the other branch carrying
   the extremes (`0x7fffffff`, `-0x7fffffff`, `-0x80000000`). The phi merges
   both shapes; assumptions come from warmup, inputs from attack.

The original only `%DebugPrint`s its result — it never asserts semantics.
On V8 15.4 (2026-09 sweep) BOTH tier configs print
`HeapNumber -nan (0xfffefffffff6ffff)` — a NON-canonical NaN payload
(canonical qNaN is 0x7ff8/0xfff8-prefixed), which smells like bits read
out-of-bounds rather than computed. Whether that is a live OOB or a legit
NaN is exactly what the tier-diff oracle adjudicates: interpreter semantics
give `NaN` (in-bounds number + undefined + in-bounds number); any other
value or bit-pattern in the optimized run is a finding.

```javascript
// Target: CheckedUint32Bounds — BCE underflow shape (regress-bce-underflow)
function f2(a, c, x, i, d) { return a[x + c] + a[x - 0] + a[i - d]; }
function f(a, i, bool) {
  if (bool) return f2(a, 0x7fffffff, i, i, -0x80000000);
  return f2(a, -3, 4, i, 0);
}
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const A = [0, 1, 2, 3, 4];
const INPUTS = [-0x7fffffff, -0x7ffffffe, -2147483648, -1, 0, 1];
%PrepareFunctionForOptimization(f);
f(A, 0, false); f(A, 0, false); f(A, 0, false);   // benign branch warmup
const before = []; for (const x of INPUTS) before.push(f(A, x, true));
%OptimizeFunctionOnNextCall(f);
f(A, 0, false); f(A, 0, false); f(A, 0, false);
const after = []; for (const x of INPUTS) after.push(f(A, x, true));
let bad = 0;
for (let k = 0; k < INPUTS.length; k++)
  if (!Object.is(before[k], after[k])) {
    print("TIER-DIFF " + show(INPUTS[k]) + ": " + show(before[k]) + " != " + show(after[k]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
```

(`-0x7fffffff` is the sharpest input: `x+c = 0` and `i-d = 1` are both
in-bounds, only `x-0` goes OOB-negative — a properly-kept check deopts and
returns NaN; an eliminated one reads raw memory.)

## Common pitfalls

- Warmup MUST stay in-bounds (small ints); boundary overflow in warmup
  retypes the feedback to double and the checked op never appears.
- Keep runtime bounded: no million-iteration loops; the pair-list form above
  is the right shape.
- Comparing with `===` misses `-0`/`0` and NaN — always `Object.is`.
- Printing via `%DebugPrint` leaks heap addresses (nondeterministic across
  processes) — compare VALUES, never print objects.
