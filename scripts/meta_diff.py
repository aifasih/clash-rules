#!/usr/bin/env python3
"""Compare two sources/meta snapshots; print per-file added/removed entries (capped)."""
import os, sys
old_dir, new_dir = sys.argv[1], sys.argv[2]
cap = 30
files = sorted(set(os.listdir(old_dir)) | set(os.listdir(new_dir)))
total_add = total_del = 0
for f in files:
    def load(d):
        p = os.path.join(d, f)
        if not os.path.exists(p): return set()
        return {ln.strip() for ln in open(p, encoding='utf-8', errors='ignore') if ln.strip() and not ln.strip().startswith('#')}
    old, new = load(old_dir), load(new_dir)
    add, dele = sorted(new - old), sorted(old - new)
    if not add and not dele: continue
    total_add += len(add); total_del += len(dele)
    print(f"## {f}: +{len(add)} / -{len(dele)}")
    for x in add[:cap]: print(f"  + {x}")
    if len(add) > cap: print(f"  + ... 其余 {len(add)-cap} 条见 PR 文件 diff")
    for x in dele[:cap]: print(f"  - {x}")
    if len(dele) > cap: print(f"  - ... 其余 {len(dele)-cap} 条见 PR 文件 diff")
print(f"\n合计: 新增 {total_add} / 删除 {total_del}")
