# fails when tacit-core has a normal dependency that isn't in crates/tacit-core/deps.allow, or anything the workspace pulls in has a licence that isn't GPL-3.0 compatible
# usage: python3 tools/check_deps.py   (tools/check.sh runs it)
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

# the licences the tree may carry. cargo-deny isn't installed here, so this is the licence check
OK_LICENCES = {"MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "ISC",
               "Unicode-3.0", "Unicode-DFS-2016", "Zlib", "CC0-1.0", "Unlicense", "MPL-2.0", "GPL-3.0-or-later"}

# --all-features or tacit-tpm (tacitd under tpm) and its deps aren't in the resolve
meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--all-features"],
                                 capture_output=True, text=True, check=True).stdout)
pkgs = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
core_id = next(i for i, p in pkgs.items() if p["name"] == "tacit-core")

allowed = set()
with open("crates/tacit-core/deps.allow") as f:
    for line in f:
        line = line.split("#")[0].strip()
        if line:
            allowed.add(line)

# normal deps only, dev and build ones don't ship
def normal(node):
    return [d["pkg"] for d in node["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

direct = {pkgs[i]["name"] for i in normal(nodes[core_id])}
bad = [f"tacit-core depends on {n}, which isn't in deps.allow" for n in sorted(direct - allowed)]

# every workspace crate ships in something, the binaries and the browser core
seen, todo = set(), [d for i in meta["workspace_members"] for d in normal(nodes[i])]
while todo:
    i = todo.pop()
    if i in seen:
        continue
    seen.add(i)
    todo += normal(nodes[i])

def licence_ok(expr):
    # "A OR B", "(A OR B) AND C": every AND part needs one OK alternative
    for part in re.split(r"\s+AND\s+", expr):
        alts = [a.strip("() ") for a in re.split(r"\s+OR\s+", part.replace("/", " OR "))]
        if not any(a in OK_LICENCES for a in alts):
            return False
    return True

for i in sorted(seen, key=lambda i: pkgs[i]["name"]):
    p = pkgs[i]
    if not p["license"] or not licence_ok(p["license"]):
        bad.append(f"{p['name']} {p['version']} has licence {p['license']!r}")

print("\n".join(bad))
sys.exit(1 if bad else 0)
