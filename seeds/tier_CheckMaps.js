// CheckMaps [P0] map-kind-confusion: same-name/different-in-object-offset polymorphic load, in-place map transitions, delete-deprecation and prototype-shadow probes
const PROTO = { x: 987.5 }; // sentinel only reachable through a wrongly-hoisted prototype load

function f(x) {
  let o;
  if (x !== x) {
    // NaN boundary: own property deleted after the map is established -> map deprecation
    o = { x: x, y: 2, tag: 11 };
    delete o.y;
  } else if (Object.is(x, -0)) {
    // -0 boundary: own 'x' shadows a prototype 'x' -> receiver map + proto validity MapChecks
    o = Object.create(PROTO);
    o.x = x;
    o.z = 1234.5;
  } else if (x >= 2147483648) {
    // huge magnitudes: 'x' sits one in-object slot HIGHER than in the small-int shape
    o = { tag: 11, x: x, y: 2 };
    o.y = 1234.5;
  } else {
    // small int / fractional: 'x' is the FIRST in-object property
    o = { x: x, tag: 11 };
    o.tag = 1234.5; // Smi->Double field transition AFTER the map was fixed
  }
  return o.x; // sentinels 11 / 2 / 1234.5 / 987.5 are not in INPUTS, so an offset mix-up is visible
}

function show(v) { return Object.is(v, -0) ? "-0" : (v !== v ? "NaN" : String(v)); }

// Every recipe boundary, as the value stored at the probed slot.
// The value shape also drives field representation (Smi vs Double) so the
// address computation is crossed with each boundary.
const INPUTS = [1, 1.5, -0, NaN, 1073741823, 2147483648, 4294967295, 4294967296.5, 0];

%PrepareFunctionForOptimization(f);
f(INPUTS[0]); f(INPUTS[INPUTS.length - 1]);        // skeleton warmup: shape A only
f(NaN); f(-0); f(2147483648);                     // extra warmup: every construction path

const before = []; for (const x of INPUTS) before.push(f(x));   // interpreter ground truth
%OptimizeFunctionOnNextCall(f);
f(INPUTS[0]); f(INPUTS[0]); f(INPUTS[0]);         // absorb compilation timing
const after = []; for (const x of INPUTS) after.push(f(x));     // TurboFan truth

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF " + show(INPUTS[i]) + ": " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");