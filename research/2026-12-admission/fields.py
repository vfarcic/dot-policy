import sys, re
from flatten import paths
pat = re.compile(sys.argv[1], re.I)
for f in sys.argv[2:]:
    g, v, k, sc, out = paths(f)
    hits = [p for p in out if pat.search(p) and ".initProvider." not in p and "Ref" not in p and "Selector" not in p]
    print(f"## {k} {g}"); [print("  ", h) for h in hits[:14]]
