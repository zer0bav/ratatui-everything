#!/usr/bin/env bash
# End-to-end CLI benchmarks with hyperfine: what a user (or an agent through MCP) actually waits for.
#
#   benches/cli.sh [path/to/rte] [more rte binaries to compare...]
#
# Inputs are generated once into $RTE_BENCH_DIR (default ~/.cache/rte-bench, on disk, ~150 MB).
# Results go to target-independent markdown in $RTE_BENCH_DIR/results-<label>.md.
set -euo pipefail

command -v hyperfine >/dev/null || { echo "needs hyperfine" >&2; exit 1; }
command -v python3 >/dev/null || { echo "needs python3" >&2; exit 1; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIR=${RTE_BENCH_DIR:-$HOME/.cache/rte-bench}
mkdir -p "$DIR"
BINS=("$@")
[ ${#BINS[@]} -eq 0 ] && BINS=("$ROOT/target/release/rte")

python3 - "$DIR" <<'PY'
import json, os, random, sys
d = sys.argv[1]
random.seed(7)
def out(name):
    return open(os.path.join(d, name), "w")

if not os.path.exists(os.path.join(d, "big.json")):
    items = [{"id": i, "name": f"user{i}", "email": f"user{i}@example.com", "active": i % 3 == 0,
              "score": round(random.random() * 100, 3), "tags": random.sample(["a", "b", "c", "d", "e"], 3),
              "address": {"city": random.choice(["Trabzon", "Berlin", "Austin", "Kyoto"]), "zip": f"{i:05}"}}
             for i in range(120_000)]
    with out("big.json") as f:
        json.dump({"service": "bench", "version": 3, "items": items}, f)
if not os.path.exists(os.path.join(d, "big.csv")):
    with out("big.csv") as f:
        f.write("id,name,city,score,active,created\n")
        for i in range(200_000):
            f.write(f"{i},user{i},{random.choice(['Trabzon','Berlin','Austin','Kyoto'])},"
                    f"{random.random()*100:.3f},{str(i%2==0).lower()},2026-{1+i%12:02}-{1+i%28:02}\n")
if not os.path.exists(os.path.join(d, "big.log")):
    lv = ["INFO"] * 12 + ["DEBUG"] * 5 + ["WARN"] * 2 + ["ERROR"]
    with out("big.log") as f:
        for i in range(300_000):
            if i % 10 == 0:
                f.write(json.dumps({"ts": f"2026-12-02T10:{i//6000%60:02}:{i//100%60:02}Z", "level": random.choice(lv).lower(),
                                    "msg": "request served", "path": f"/api/v1/items/{i}", "ms": random.randint(1, 900)}) + "\n")
            else:
                f.write(f"2026-12-02 10:{i//6000%60:02}:{i//100%60:02}.{i%1000:03} {random.choice(lv):5} worker-{i%8} "
                        f"handled job {i} in {random.randint(1,900)}ms\n")
if not os.path.exists(os.path.join(d, "big.md")):
    with out("big.md") as f:
        for i in range(2_000):
            f.write(f"## Section {i}\n\nSome *text* with `code` and a [link](https://example.com/{i}).\n\n"
                    f"- item one\n- item two\n\n```rust\nfn f{i}(x: u32) -> u32 {{ x * {i} }}\n```\n\n")
if not os.path.exists(os.path.join(d, "random.bin")):
    with open(os.path.join(d, "random.bin"), "wb") as f:
        f.write(random.randbytes(32 * 1024 * 1024))
PY

# A big real ELF: the largest of a few common binaries that exist on this machine.
ELF=""
for c in /usr/lib/libLLVM*.so* /usr/lib/x86_64-linux-gnu/libLLVM*.so* /usr/bin/docker /usr/bin/node /usr/bin/python3*; do
  [ -f "$c" ] && [ "$(stat -Lc %s "$c")" -gt "${size:-0}" ] && { ELF=$c; size=$(stat -Lc %s "$c"); }
done
ELF=$(readlink -f "${ELF:-/bin/ls}")
echo "big ELF: $ELF ($(( $(stat -Lc %s "$ELF") / 1048576 )) MiB)"

cmds=()
for b in "${BINS[@]}"; do
  n=$(basename "$(dirname "$b")")-$(basename "$b")
  [ ${#BINS[@]} -eq 1 ] && n=rte
  cmds+=(
    -n "$n inspect big.json (15 MB)"    "$b inspect $DIR/big.json"
    -n "$n inspect big.csv (200k rows)" "$b inspect $DIR/big.csv"
    -n "$n inspect big.log (300k lines)" "$b inspect $DIR/big.log"
    -n "$n inspect ELF"                 "$b inspect $ELF"
    -n "$n inspect random 32 MiB"       "$b inspect $DIR/random.bin"
    -n "$n snapshot big.json"           "$b snapshot $DIR/big.json"
    -n "$n snapshot big.json expand-all" "$b snapshot $DIR/big.json --keys E"
    -n "$n snapshot big.csv sort"       "$b snapshot $DIR/big.csv --keys llss"
    -n "$n snapshot big.log filter"     "$b snapshot $DIR/big.log --keys /ERROR<enter>"
    -n "$n snapshot big.md"             "$b snapshot $DIR/big.md"
    -n "$n snapshot ELF imports"        "$b snapshot $ELF --keys 4"
    -n "$n snapshot ELF strings"        "$b snapshot $ELF --keys 6"
    -n "$n snapshot random hex search"  "$b snapshot $DIR/random.bin --keys /x:de<space>ad<space>be<space>ef<enter>"
    -n "$n snapshot explorer"           "$b snapshot $DIR"
  )
done

label=${RTE_BENCH_LABEL:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo run)}
hyperfine -N --warmup 1 --min-runs 5 --export-markdown "$DIR/results-$label.md" "${cmds[@]}"
echo "results: $DIR/results-$label.md"
