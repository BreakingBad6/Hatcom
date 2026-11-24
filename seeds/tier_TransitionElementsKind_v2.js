// TransitionElementsKind (PACKED_DOUBLE -> PACKED_ELEMENTS): storing an object into a
// freshly built double array after a pre-transition indexOf observation; the migrated
// double slots are then read through a dynamic-index load and indexOf searches.
function f(x) {
  var a = [];
  a.push(2.5);
  a.push(3.5);
  a.push(x);                    // PACKED_DOUBLE for every numeric boundary
  var pre = a.indexOf(3.5);     // observes PACKED_DOUBLE before the object store; must be 1
  a[0] = { v: x };              // <- TransitionElementsKind(PACKED_DOUBLE -> PACKED_ELEMENTS)
  var post = a.indexOf(3.5);    // rereads the migrated backing store; must still be 1
  var i = post + 1;             // dynamic index: 2 iff the migration preserved element 1
  return show(a[0]) + "|" + show(a[i]) + "|" + a.indexOf(x) + "|" + pre + "|" + post;
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

const INPUTS = [1, 1.5, -0, NaN, 1073741823, 2147483648, 4294967295, 4294967296.5, 0];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);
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