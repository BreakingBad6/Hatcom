# Map / Element-Kind Confusion (the classic CVE-dense corridor)

**Triggers**: `CheckMaps`, `TransitionElementsKind`, `CheckSmi`, `ElementsTransition`

**Shared-code anchors**: `src/compiler/js-native-context-specialization.cc`
(map-check insertion, element access lowering), `src/compiler/access-info.cc`
(map/field inference), `src/compiler/typer.cc` + `simplified-lowering.cc`
(`CheckSmi` elision from feedback), `src/objects/elements-kind.h` (the kind
lattice: PACKED_SMI -> PACKED_DOUBLE -> PACKED_ELEMENTS, never backwards).

## JS surfaces that produce these nodes

- **Shape table indexed by scalar inputs** (THE pattern that fits the oracle
  skeleton): `const S = [1, 2, 3]; const D = [1.5, 2.5]; const ARR = [S, D];`
  `function f(k, i) { return ARR[k][i] + 1; }` — warm ONLY with `k=0`
  (PACKED_SMI feedback), then the INPUTS sweep crosses `k=1` (PACKED_DOUBLE).
- Property shape table: `const OBJS = [{x: 1}, {x: 1, y: 2}];`
  `function f(k) { return OBJS[k].x; }` — same-site polymorphic map load.
- Self-mutating sweep: `function f(k) { a[k] = 1.5; return a[0] * 2; }` where
  warmup kept `a` PACKED_SMI and the sweep forces the transition mid-run.
- Feedback staleness: warm `x + 1` on Smis, probe with a HeapNumber-valued
  element (`2 ** 31`, `1.5`, `-0`) read from the same table.
- Map swap mid-flight: delete a property between warmup and the probe
  (`delete o.y` deprecates the map; optimized code reading the old field
  offset from the migrated object is the confusion).

## The hazard: a guard removed on a stale shape belief

TurboFan specializes element access and property loads on the FEEDBACK maps,
then eliminates or narrows `CheckMaps` / `CheckSmi` based on inferred map
sets. Historically the highest-yield JIT bug class: if the map set, element
kind, or Smi-ness belief goes stale (transition after optimization, map
deprecation/migration, prototype change, polymorphic site collapsed too
early), the optimized code dereferences the OLD layout — reading raw double
bits as a tagged Smi, a double-array slot as a pointer, or a field at the
wrong offset. Most such bugs show up as a WRONG VALUE (oracle-visible), the
worst as OOB (ASAN-visible on the VM). `CheckMaps` vanishing from the graph
is exactly the H1 hazard rule — this category is what that rule was built to
catch.

## Boundary values that drive the transitions

Every one of these must appear literally in the seed (they are the DATA that
forces kind changes and boxing): `1` (Smi), `1.5` (PACKED_DOUBLE transition),
`-0` (double with sign bit; also the classic `CheckSmi`-elision miss),
`NaN` (double hole-adjacent), `1073741823` / `2147483648` (Smi ceiling and
the first HeapNumber on 31-bit Smi builds), `4294967295` / `4294967296.5`
(uint32 edge and a forced double), `0`.

## Complete working example

```javascript
// Target: TransitionElementsKind / CheckMaps via dual-kind shape table
const S = [1, 1073741823, 42, 7];   // PACKED_SMI (1073741823 = Smi ceiling)
const D = [1.5, 2.5, -0, NaN, 2147483648, 4294967295, 4294967296.5]; // DOUBLE
const ARR = [S, D];
function f(k, i) { return ARR[k][i] + 1; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [[0, 0], [0, 2], [1, 0], [1, 2], [1, 4], [1, 6]];
%PrepareFunctionForOptimization(f);
f(0, 0); f(0, 1);                  // warm ONLY the PACKED_SMI path
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1]));
%OptimizeFunctionOnNextCall(f);
f(0, 0); f(0, 0); f(0, 0);
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1]));
let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + INPUTS[i] + "]: " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
```

The interpreter `before` row is ground truth for BOTH shapes; optimized code
that baked in the Smi-only feedback must deopt-or-double on `k=1` rows — a
wrong value there (e.g. `1.5 + 1` coming out as a garbage Smi, or `2 ** 31`
wrapping) is a live type-confusion finding.

## Anti-patterns (all rejected by the gates)

- Building the arrays INSIDE `f` — fresh literals never share feedback maps;
  the table must be captured OUTSIDE so one call site sees both shapes.
- Warming both shapes — polymorphic-by-design feedback rarely miscompiles;
  the danger is monomorphic feedback met with the OTHER shape.
- Random object graphs / `Math.random` shapes — non-deterministic, banned.
