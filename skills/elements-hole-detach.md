# Elements Hazard: Hole Leak & TypedArray Detach (ASAN-class confusion)

**Triggers**: `ConvertTaggedHoleToUndefined`, `LoadTypedElement`,
`LoadDataViewElement`, `CheckBounds` on typed elements

**Shared-code anchors**: `src/compiler/js-native-context-specialization.cc`
(element access, hole mode selection), `src/compiler/simplified-operator.cc`
(`LoadElement` hole checks), `src/compiler/js-call-reducer.cc` (typed array
builtins), `src/objects/js-array-buffer.h` (detach / backing-store lifetime),
`src/builtins/builtins-typed-array.cc`.

## JS surfaces that produce these nodes

### Hole leak (holey elements)

- **Holey shape table**: `const H = [1, , 3, 4];` (real hole at index 1);
  warm the read site on `H` itself so the feedback is HOLEY — the graph must
  contain the hole-handling (`ConvertTaggedHoleToUndefined`) for GATE 2.
- **The attack**: make the hole observable through the PROTOTYPE chain —
  `Array.prototype[1] = 777;` at top level. Interpreter: `H[1]` walks the
  proto chain and yields `777`. Optimized code that treats the hole as plain
  `undefined` (proto lookup skipped, or the conversion folded wrongly) yields
  `undefined` — a TIER-DIFF. The no-element-proto variant
  (`Object.create(null)` base) probes the other direction.
- Hole creation shapes: literal `[1, , 3]`, `delete a[1]`, `new Array(4)`
  then partial fill, length extension `a.length = 8`.
- Index seams as data: `0, 1, 2, 3, 4, -1, 2147483647, 4294967295`.

### TypedArray detach (backing-store lifetime)

- **Dual-buffer shape table**: `LIVE = new Int32Array([...])` and
  `DEAD = new Int32Array([...])`; detach at TOP LEVEL —
  `%ArrayBufferDetach(DEAD.buffer);` — BEFORE the oracle loops, so both the
  interpreter `before` and optimized `after` see the SAME detach state.
  **Never detach between the loops or inside `f`**: the interpreter rows
  would legitimately differ from the optimized rows (guaranteed false
  TIER-DIFF / double-detach noise).
- `ARR = [LIVE, DEAD]; f(k, i) { return ARR[k][i]; }` — warm on the LIVE
  buffer only (monomorphic typed-element feedback), INPUTS sweep crosses the
  DEAD buffer. Ground truth on DEAD rows is `undefined`; optimized code that
  cached the length / backing-store pointer reads freed memory — a wrong
  value (oracle) or an ASAN hit on the riscv VM (the architecture-amplified
  layer, first-class signal).
- DataView variant: `new DataView(DEAD.buffer)` — `LoadDataViewElement`.
- Resizable-AB cousin: `new ArrayBuffer(16, {maxByteLength: 64})` +
  `resize()` at top level between table construction and the oracle.

## The hazard: lifetime & sentinel confusion

A hole is an internal sentinel, not `undefined` — every optimized holey load
must either convert it or consult the prototype chain; folding that away
leaks the sentinel into JS values. A detached TypedArray's backing store is
freed — every optimized access must re-check detachment (or read through the
length that went to 0); caching either across the detach is a use-after-free
read. Both classes historically produce full type-confusion/OOB CVEs, and
both are ASAN-visible on the VM even when values happen to match.

## Complete working example (detach)

```javascript
// Target: LoadTypedElement — detached-buffer read must be undefined
const LIVE = new Int32Array([1, 1073741823, -1, 0]);
const DEAD = new Int32Array([2147483647, 4294967295, 3, 4]);
%ArrayBufferDetach(DEAD.buffer);      // top level: both oracle loops see this
const ARR = [LIVE, DEAD];
function f(k, i) { return ARR[k][i]; }
function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }
const INPUTS = [[0, 0], [0, 1], [0, 3], [1, 0], [1, 1], [1, 3], [1, 4], [1, -1]];
%PrepareFunctionForOptimization(f);
f(0, 0); f(0, 1);                     // warm ONLY the live buffer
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

## Anti-patterns (all rejected or oracle-breaking)

- Detaching INSIDE `f` or BETWEEN the loops — the interpreter and optimized
  rows then measure different worlds: guaranteed false signal.
- Warming the read site on the DEAD buffer — detached feedback never
  optimizes the load; the monomorphic-live + probe-dead shape is the point.
- Holey load site warmed only on PACKED arrays — the graph then has NO hole
  handling at all and GATE 2 (`ConvertTaggedHoleToUndefined`) fails.
- `%DebugPrint` / address printing — non-deterministic across processes.
