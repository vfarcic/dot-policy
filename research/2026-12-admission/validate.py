"""Check each manifest's spec against its CRD schema: unknown fields and wrong types."""
import os, glob, yaml
S = {}
for f in glob.glob("crds/*.yaml"):
    d = yaml.safe_load(open(f))
    for v in d["spec"]["versions"]:
        S[(f'{d["spec"]["group"]}/{v["name"]}', d["spec"]["names"]["kind"])] = v["schema"]["openAPIV3Schema"]["properties"]["spec"]
TY = {"string": str, "boolean": bool, "integer": int, "number": (int, float), "object": dict, "array": list}
def chk(val, sch, path, errs):
    t = sch.get("type")
    if t and not isinstance(val, TY[t]) and not (sch.get("x-kubernetes-int-or-string") and isinstance(val, (int, str))):
        errs.append(f"{path}: {type(val).__name__} not {t}"); return
    if isinstance(val, dict) and "properties" in sch:
        for k, v in val.items():
            if k not in sch["properties"]: errs.append(f"{path}.{k}: unknown")
            else: chk(v, sch["properties"][k], f"{path}.{k}", errs)
    if isinstance(val, list) and "items" in sch:
        for i, v in enumerate(val): chk(v, sch["items"], f"{path}[{i}]", errs)
bad = 0
for f in sorted(glob.glob("manifests/*.yaml")):
    m = yaml.safe_load(open(f)); key = (m["apiVersion"], m["kind"])
    if key not in S: continue
    errs = []; chk(m["spec"], S[key], "spec", errs)
    if errs: bad += 1; print(os.path.basename(f), errs)
print("manifests with schema errors:", bad)
