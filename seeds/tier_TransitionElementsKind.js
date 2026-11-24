// TransitionElementsKind + StoreElement: a keyed store of a Number-typed value into a
// fresh PACKED_SMI array must migrate the backing store PACKED_SMI -> PACKED_DOUBLE
// inside optimized code; a wrong migration leaves raw double bits as tagged values.
function mkArray() {
  // built with push so the elements are a private (non-COW) FixedArray; all instances
  // share one PACKED_SMI_ELEMENTS map, which is what the IC feedback records.
  var a = [];
  for (var j = 0; j < 8; j++) a.push(j);
  return a;
}

function f(a, v) {
  var w = v * 2;        // kNumber feedback => statically a Number, never a Smi
  a[3] = w * 0.5;       // <- TransitionElementsKind(PACKED_DOUBLE) + StoreElement
  return a.join("|");   // generic read of the whole backing store (garbage if it misfired)
}

function show(v) {
  return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v));
}

const INPUTS = [1, 1.5, -0, NaN, 1073741823, 2147483648, 4294967295, 4294967296.5, 0];

%PrepareFunctionForOptimization(f);
// warmup with the same value shape as the boundaries: Smi, fractional, huge double.
// the fractional / huge-double calls are the ones where the interpreter actually
// performs the PACKED_SMI -> PACKED_DOUBLE store transition (that is the feedback
// the transition node is rebuilt from); they also pin the '*' feedback to kNumber.
f(mkArray(), INPUTS[0]);
f(mkArray(), INPUTS[INPUTS.length - 1]);
f(mkArray(), 1.5);
f(mkArray(), 4294967296.5);

const before = [];
for (const x of INPUTS) before.push(f(mkArray(), x));

%OptimizeFunctionOnNextCall(f);
f(mkArray(), INPUTS[0]);
f(mkArray(), INPUTS[0]);
f(mkArray(), INPUTS[0]);

const after = [];
for (const x of INPUTS) after.push(f(mkArray(), x));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");