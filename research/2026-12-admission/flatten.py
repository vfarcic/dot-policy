"""Print a CRD's spec field paths (one per line, with type), for the newest served version."""
import sys, yaml
def walk(s, p, out, depth=0):
    t = s.get("type", "object")
    if t == "object" and "properties" in s:
        for k, v in s["properties"].items(): walk(v, f"{p}.{k}", out, depth+1)
    elif t == "array" and "items" in s:
        it = s["items"]
        if it.get("type", "object") == "object" and "properties" in it:
            for k, v in it["properties"].items(): walk(v, f"{p}[].{k}", out, depth+1)
        else: out.append(f"{p}[]: {it.get('type','?')}")
    else: out.append(f"{p}: {t}")
def paths(f):
    d = yaml.safe_load(open(f))
    v = [x for x in d["spec"]["versions"] if x.get("served")][-1]
    out = []; walk(v["schema"]["openAPIV3Schema"]["properties"]["spec"], "spec", out)
    return d["spec"]["group"], v["name"], d["spec"]["names"]["kind"], d["spec"].get("scope"), out
if __name__ == "__main__":
    for f in sys.argv[1:]:
        g, v, k, sc, out = paths(f); print(f"# {g}/{v} {k} ({sc}) {len(out)} fields")
