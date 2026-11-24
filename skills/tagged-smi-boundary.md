# Tagged <-> Untyped Boundaries (Smi range, -0, HeapNumber transitions)

**Triggers**: `ChangeInt32ToTagged`, `ChangeTaggedToInt32`, `CheckedSmiTagInt32`, `ChangeFloat64ToTagged`, `TruncateTaggedToWord32`

**Shared-code anchors**: `src/compiler/representation-change.cc`
(`GetTaggedPointerRepresentationOf`, `GetTaggedSignedRepresentationOf`),
`src/compiler/simplified-lowering.cc` (Smi vs HeapNumber decision),
`src/compiler/typer.cc` (Smi range inference)

## JS surfaces that produce these nodes

- Any arithmetic whose result crosses the Smi boundary: with pointer
  compression, Smis are 31-bit (`-2^30 .. 2^30-1`); without, 32-bit
- Accumulator loops: `s = (s + step)` crossing `1073741823` (`2^30-1`) or
  `-1073741824`
- `-0` forcing a HeapNumber box (`0 - 0` vs `0 * -1` warmup pairs)
- Polymorphic feedback: same site seeing Smi then double then string

## The hazard: "this fits in a Smi" proven once, violated later

TurboFan tags int32 results as Smis when the typer's range says they fit. A
wrong range (e.g. missing an overflow path, wrong feedback from warmup) makes
optimized code store a value outside Smi range into a Smi-typed slot — the
textbook type-confusion primitive (HeapNumber bits / pointers reinterpreted).
The reverse (untagging something boxed) fails on `-0` and HeapNumbers with
int-valued doubles.

## Complete working example

```javascript
// Target: ChangeInt32ToTagged / Smi boundary crossing in an accumulator
function f(n) { let s = 0; for (let i = 0; i < n; i++) s = (s + 3) | 0; return s; }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }
const INPUTS = [1, 10, 357913942, 715827883, 1073741823, 2147483647];
%PrepareFunctionForOptimization(f);
f(INPUTS[1]); f(INPUTS[1]);
const before = []; for (const x of INPUTS) before.push(f(x));
%OptimizeFunctionOnNextCall(f);
f(INPUTS[1]); f(INPUTS[1]); f(INPUTS[1]);
const after = []; for (const x of INPUTS) after.push(f(x));
let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
```

(The `n` values are chosen so `3*n` lands just below / on / above the 31-bit
Smi ceiling 2^30 and the int32 wrap at 2^31.)

## Boundary values that matter

- Loop counts making the accumulator hit `2^30 - 1`, `2^30`, `2^31 - 1`,
  `2^31` exactly
- Negative mirror: `-2^30`, `-2^31`
- `-0` producers: `0 * -1`, `-(0)` fed into a Smi-typed local
- Doubles with integer values (`2147483648.0`) fed where Smi was inferred

## Common pitfalls

- Do NOT wrap the accumulator with `| 0` if you want the double-promotion
  path visible; keep two variants (with and without `| 0`).
- Loop counts must keep total runtime sane on an interpreter — cap n so the
  unoptimized run stays under ~2s.
- Storing results into an array first (`out.push(s)`) also exercises element
  kind transitions (PACKED_SMI -> PACKED_DOUBLE) — worth a variant.
