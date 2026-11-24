// Tier-diff oracle validation seed 06 - shift amount truncation and typer range
// Target: Word32Shl with s & 31 masking - typer range of shift results
// Shape: historical shift-range typer bugs (x << 31 min/max range mistakes)
// Oracle: interpreter value vs %OptimizeFunctionOnNextCall'd TurboFan value

function f(x, s) { return (x << s) | 0; }
function show(v) { return Object.is(v, -0) ? "-0" : String(v); }

const INPUTS = [[1,0],[1,31],[1,32],[-1,32],[3,33],[1,-1],
                [2147483647,1],[1,63],[2,-31],[-2147483648,1]];

%PrepareFunctionForOptimization(f);
f(1, 1); f(2, 2);
const before = []; for (const p of INPUTS) before.push(f(p[0], p[1]));
%OptimizeFunctionOnNextCall(f);
f(1, 1); f(1, 1); f(1, 1);
const after = []; for (const p of INPUTS) after.push(f(p[0], p[1]));

let bad = 0;
for (let i = 0; i < INPUTS.length; i++)
  if (!Object.is(before[i], after[i])) {
    print("TIER-DIFF [" + INPUTS[i] + "]: " + show(before[i]) + " != " + show(after[i]));
    bad++;
  }
print(bad ? "SUSPECT(" + bad + ")" : "ok");
