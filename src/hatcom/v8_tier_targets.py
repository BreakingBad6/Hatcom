from dataclasses import dataclass
@dataclass(frozen=True)
class TierTarget:
    node: str
    category: str
    js_surfaces: tuple[str, ...]
    boundaries: tuple[str, ...]
    note: str
    priority: str
    skip: bool = False
    skip_reason: str = ""
_W32_SIGN_EDGES = ("-1", "-2147483648", "2147483647", "4294967295", "0", "1")
_D2W_EDGES = ("0", "-0", "NaN", "Infinity", "2147483647.5", "2147483648",
              "-2147483648.5", "4294967295.5", "4294967296", "1.5", "-1.5")
_KIND_EDGES = ("1", "1.5", "-0", "NaN", "1073741823", "2147483648",
               "4294967295", "4294967296.5", "0")
_IDX_SEAMS = ("0", "1", "2", "3", "4", "-1", "2147483647", "4294967295")
TIER_TARGETS: dict[str, TierTarget] = {
    "ChangeUint32ToFloat64": TierTarget(
        "ChangeUint32ToFloat64", "word32-to-float64",
        ("(x >>> 0) + 0.5", "Uint32Array load into double math",
         "(x | 0) < (x >>> 0) unsigned side"),
        _W32_SIGN_EDGES,
        "SimplifiedLowering picks signed vs unsigned converter from the typer "
        "range; wrong range -> values >= 2^31 come out negative as doubles. "
        "RISC-V fcvt.wu vs x64 conventions amplify a wrong pick.",
        priority="P0"),
    "ChangeInt32ToFloat64": TierTarget(
        "ChangeInt32ToFloat64", "word32-to-float64",
        ("(x | 0) + 0.5", "Int32Array load into double math",
         "Math.imul(x, x) result printed"),
        _W32_SIGN_EDGES,
        "Signed converter fed an unsigned-typed (or vice versa) value; "
        "INT32_MIN is the sharpest single probe.",
        priority="P0"),
    "TruncateFloat64ToWord32": TierTarget(
        "TruncateFloat64ToWord32", "float64-to-word32",
        ("x | 0", "x >>> 0", "a[x] with double-typed index", "a << x shift amount"),
        _D2W_EDGES,
        "Truncation elided when value believed already-integral; NaN/-0/Inf "
        "and 2^31/2^32 seams are the clause-defined corners that folds get "
        "wrong.",
        priority="P0"),
    "CheckedFloat64ToInt32": TierTarget(
        "CheckedFloat64ToInt32", "float64-to-word32",
        ("x + 1 | 0 warmed on small ints, then fed 2^31",
         "Math.trunc then | 0 on boundary doubles"),
        ("2147483648", "-2147483649", "0.5", "-0.5", "NaN", "2147483647"),
        "Checked op must DEOPT on out-of-range/fractional input; a wrong "
        "typer range skips the check and silently wraps.",
        priority="P0"),
    "ChangeInt32ToInt64": TierTarget(
        "ChangeInt32ToInt64", "word32-to-word64",
        ("BigInt.asIntN(64, BigInt(x | 0))",
         "BigInt.asUintN(64, BigInt(x | 0)) equality probe",
         "ta[(i >>> 0) + base] index materialization"),
        ("-1", "-2147483648", "2147483647", "0x40000000"),
        "Extension elided on wrong 'already-extended' belief; x64 zero-extends "
        "32-bit ops implicitly, riscv addw SIGN-extends — dirty high bits only "
        "surface on riscv. Highest-value architecture-amplified category.",
        priority="P0"),
    "ChangeUint32ToUint64": TierTarget(
        "ChangeUint32ToUint64", "word32-to-word64",
        ("BigInt.asUintN(64, BigInt(x >>> 0))",
         "unsigned index arithmetic feeding element access"),
        ("4294967295", "2147483648", "-1", "0"),
        "Zero-extension elimination analog; negative index zero- vs "
        "sign-extended after BCE is the OOB shape.",
        priority="P0"),
    "TruncateInt64ToInt32": TierTarget(
        "TruncateInt64ToInt32", "word32-to-word64",
        ("BigInt.asIntN(32, b)", "BigInt.asUintN(32, b)",
         "Number(BigInt.asIntN(32, b + (b << 32n)))"),
        ("0xdeadbeef12345678", "0x0000000180000000", "0xffffffff", "-1"),
        "Wrap merged with upstream shift/add assuming high bits don't-care; "
        "feed dirty-high-word 64-bit values and compare the surviving low "
        "word. Note: in pure JS the machine-level "
        "TruncateInt64ToInt32 is wasm lowering (i32.wrap_i64) and does not "
        "appear; the reachable surface is the BigIntAsIntN/AsUintN simplified "
        "nodes — reach contract OR-matches those.",
        priority="P0"),
    "Uint32LessThan": TierTarget(
        "Uint32LessThan", "unsigned-compare",
        ("(a >>> 0) < (b >>> 0)", "(x | 0) < (x >>> 0)",
         "if ((i >>> 0) < len) a[i]  // guard form"),
        ("-1", "1", "2147483647", "-2147483648", "-2147483649", "0"),
        "Comparison kind (signed vs unsigned) chosen from typer ranges; bit-31 "
        "set values order OPPOSITELY under the two kinds. Guard form turns a "
        "flipped kind into observable OOB. slt vs sltu amplifies on riscv.",
        priority="P0"),
    "CheckedUint32Bounds": TierTarget(
        "CheckedUint32Bounds", "checked-ops-overflow",
        ("a[(i | 0) & 3]", "a[i >>> 0] with negative i",
         "a[i + 1] with i at array length seams",
         "a[x + c] + a[x - 0] + a[i - d] multi-access BCE underflow "
         "(regress-bce-underflow shape: i - (-0x80000000) poisons x-0 check)"),
        ("0", "3", "-1", "-4", "4", "2147483647", "-2147483647",
         "2147483648", "2147483649", "-2147483649"),
        "BCE consumes the typer range of the index; a wrong range (mask "
        "inference, phi of double index, underflow in index-minus-INT32_MIN) "
        "elides the check -> OOB read shows as undefined/garbage in the "
        "optimized run.",
        priority="P0"),
    "ChangeInt32ToTagged": TierTarget(
        "ChangeInt32ToTagged", "tagged-smi-boundary",
        ("let s = 0; for (...) s = s + 3;  // accumulator crossing 2^30",
         "out.push(s) across the Smi ceiling"),
        ("357913942", "715827883", "1073741823", "2147483647"),
        "Smi tagging decided from typer range (31-bit under pointer "
        "compression); crossing 2^30 / 2^31 seams must transition to "
        "HeapNumber, never wrap or confuse element kinds.",
        priority="P1"),
    "CheckedSmiTagInt32": TierTarget(
        "CheckedSmiTagInt32", "tagged-smi-boundary",
        ("s + k where feedback is Smi and result crosses the Smi range",
         "-0 producers fed into Smi-typed locals (0 * -1)"),
        ("1073741823", "-1073741824", "-0", "0"),
        "The deopt-on-Smi-overflow boundary; INT32_MIN-shaped values and -0 "
        "are the classic misses.",
        priority="P1"),
    "ChangeTaggedToInt32": TierTarget(
        "ChangeTaggedToInt32", "tagged-smi-boundary",
        ("smi-typed local later fed a double-with-integer-value",
         "polymorphic site: Smi then HeapNumber then load"),
        ("2147483648.0", "1073741824", "-2147483648", "-0"),
        "Untagging something boxed (or -0) — silent wrong-value class when "
        "the map/feedback assumption is stale.",
        priority="P1"),
    "CheckedInt32Add": TierTarget(
        "CheckedInt32Add", "checked-ops-overflow",
        ("a + b with Smi warmup then seam pairs",
         "accumulator i++ at 2147483647"),
        ("2147483647", "1", "-2147483648", "-1", "1073741823", "1073741824"),
        "Result crossing the 2^31 seam must become a double (2147483648), "
        "never wrap to -2147483648 — a skipped check is a direct value "
        "divergence the seed sees.",
        priority="P1"),
    "CheckedInt32Mul": TierTarget(
        "CheckedInt32Mul", "checked-ops-overflow",
        ("a * b at product seams", "Math.imul vs * feedback mixing"),
        ("46341", "65536", "-2147483648", "-1", "2147483647"),
        "INT32_MIN * -1 and 46341^2 are the wrap corners; typer product "
        "ranges are historically bug-prone.",
        priority="P1"),
    "CheckMaps": TierTarget(
        "CheckMaps", "map-kind-confusion",
        ("shape table ARR=[{x:1},{x:1,y:2}], f(k) warms k=0 then sweeps k=1",
         "map deprecation: delete o.y between warmup and the probe",
         "prototype-chain change after %OptimizeFunctionOnNextCall"),
        _KIND_EDGES,
        "Map guard eliminated on a stale/wrong map belief — the optimized "
        "load reads the property at the OLD offset from the NEW map's "
        "object. Highest-yield JIT bug class historically; CheckMaps "
        "vanishing from the graph is literally the H1 hazard rule.",
        priority="P0"),
    "TransitionElementsKind": TierTarget(
        "TransitionElementsKind", "map-kind-confusion",
        ("dual-kind table ARR=[Smi array, double array], f(k,i) warm k=0 only",
         "self-mutating sweep: a stays PACKED_SMI through warmup, sweep "
         "writes 1.5 mid-run forcing the transition",
         "store-transition probe: a[i]=obj after double warmup "
         "(PACKED_DOUBLE -> PACKED_ELEMENTS)"),
        _KIND_EDGES,
        "Kind transition must migrate the backing store; optimized access "
        "baked on the old kind reads raw double bits as tagged Smi (garbage "
        "value) or a double slot as a pointer (OOB, ASAN on the VM).",
        priority="P0"),
    "CheckSmi": TierTarget(
        "CheckSmi", "map-kind-confusion",
        ("feedback-stale add: warm x+1 on Smi, probe HeapNumber-valued "
         "elements (2**31, 1.5, -0) from a captured table",
         "smi-typed local later fed a double-with-integer-value at the seam"),
        _KIND_EDGES,
        "CheckSmi elided when feedback believed Smi-only; a HeapNumber "
        "flowing into a Smi-typed use is the confusion. -0 and 2^31 are "
        "the classic misses.",
        priority="P1"),
    "ConvertTaggedHoleToUndefined": TierTarget(
        "ConvertTaggedHoleToUndefined", "elements-hole-detach",
        ("holey table [1, , 3, 4] warmed on the holey shape, Array.prototype "
         "hole index set at top level so the proto lookup is observable",
         "delete a[1] / new Array(n) partial-fill hole shapes",
         "no-element-probe variant: Object.create(null) base"),
        _IDX_SEAMS,
        "The hole is an internal sentinel: every optimized holey load must "
        "convert it or consult the prototype chain. Folding that away leaks "
        "the sentinel (or skips a legitimately-observable proto read) — the "
        "classic V8 hole-leak type confusion, oracle-visible as undefined "
        "vs the proto value.",
        priority="P0"),
    "LoadTypedElement": TierTarget(
        "LoadTypedElement", "elements-hole-detach",
        ("dual-buffer table [LIVE, DETACHED] with %ArrayBufferDetach at top "
         "level BEFORE the oracle loops; warm only LIVE",
         "DataView on a detached buffer (LoadDataViewElement shape)",
         "resizable ArrayBuffer resize() before the oracle, length re-read "
         "probe"),
        _IDX_SEAMS,
        "A detached TypedArray's backing store is freed; optimized access "
        "must re-check detachment (length 0). Caching the pointer/length "
        "across the detach is a use-after-free read — wrong value on x64, "
        "ASAN-visible on the riscv VM (architecture-amplified layer).",
        priority="P0"),
    "Float64Round": TierTarget(
        "Float64Round", "float64-to-word32",
        ("Math.round(x)", "Math.floor(x) / Math.ceil(x) / Math.trunc(x)",
         "Math.abs(x) fed into 1/x to expose -0"),
        ("-0.4", "-0.5", "0.5", "-0", "2147483646.5", "-2147483648.5"),
        "Rounding must preserve -0 (round(-0.5) === -0) and half-value "
        "direction; optimized Float64Round + -0 elision is a recurring "
        "miscompile shape.",
        priority="P1"),
}
