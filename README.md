# HATCOM

HATCOM comes from a thought: give an LLM a gdb for IR graphs.

The three entry points are in `scripts/`:

- `scripts/riscv-maglev-fuzzer.py` picks an assertion in `src/maglev/` and shows the model the source around it. Each round it feeds back the Maglev graph after register allocation, the deopt trace and a diff against the previous round.
- `scripts/riscv-seam-fuzzer.py` starts from a seed file or a TurboFan node and feeds back the `--trace-turbo` dump: front-end hazards, the final Turboshaft graph and the RISC-V instructions after register allocation.
- `scripts/hatcom-v2-passdiff.py` In V2 we push HATCOM's idea further: it diffs the IR before and after passes through the "gdb" to catch removed safety checks and keep the model focused on them.

The model reads `--print-maglev-graph` and `--trace-deopt` (our gdb for IR graphs) and writes a JS test. The script runs it with and without the optimizing tier and compares the two outputs. If they differ or an assertion fires, it gets flagged.

## Requirements

- Python 3.10+ (standard library only, no pip dependencies)
- A local V8 checkout (`--v8-src`)
- A `d8` binary (RISC-V64 simulator or x86-64, `dcheck_always_on = true` recommended)
- LLM

## Setup

```
export HATCOM_LLM_API_KEY="your-key"
```

## Maglev 

```
python3 scripts/riscv-maglev-fuzzer.py --v8-src ~/v8 --list-invariants
python3 scripts/riscv-maglev-fuzzer.py --v8-src ~/v8 --local-d8 ~/v8/out/riscv64.sim/d8 --invariant ReverseByteOrder
python3 scripts/riscv-maglev-fuzzer.py --v8-src ~/v8 --local-d8 ~/v8/out/riscv64.sim/d8 --dcheck-campaign
```

`--list-invariants` prints the ranked target list. `--invariant` runs the first target whose id, function or statement contains the query, for five rounds. `--dcheck-campaign` walks the list and starts over at the top until you press Ctrl-C.

## TurboFan

```
python3 scripts/riscv-seam-fuzzer.py --v8-src ~/v8 --local-d8 ~/v8/out/riscv64.sim/d8
```

It loops over the 40 files in `seeds/`, then the 20 nodes in `src/hatcom/v8_tier_targets.py`, six rounds per session, until you press Ctrl-C.

## Pass-Diff

```
python3 src/hatcom/v8_pass_diff_miner.py --v8-src ~/v8 --mode all --limit 40
python3 scripts/hatcom-v2-passdiff.py --campaign --mode all --v8-src ~/v8 --d8 ~/v8/out/riscv64.sim/d8 --workers 1 --rounds 7 --resume
python3 scripts/hatcom-v2-passdiff.py --campaign --mode riscv_turbo --v8-src ~/v8 --d8 ~/v8/out/riscv64.sim/d8 --workers 1 --rounds 7 --resume
```

`v8_pass_diff_miner.py` prints the target list mined from V8 source and recent commits. `--mode all` runs across Turbolev, TurboFan and Maglev; `--mode riscv_turbo` focuses on RISC-V TurboFan/Turboshaft codegen. `--resume` skips targets already in the log.

## Output

- `maglev-runs/`, `seam-runs/`, `v2-passdiff-runs/`: every round's test, the `d8` output and the summary the model was shown
- `maglev-log.jsonl`, `seam-log.jsonl`, `v2-passdiff-log.jsonl`: one record per round
- `findings-maglev/`, `findings-seam/`, `findings-v2/`: candidates that held on three reruns, with the test and the traces

The exit code is 2 when at least one candidate was confirmed.
