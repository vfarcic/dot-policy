"""Run the generated Kyverno policies on each manifest separately; write results/kyverno.jsonl (id, rule, result)."""
import json, os, glob, subprocess, yaml
D = os.path.dirname(os.path.abspath(__file__))
pols = []
for f in glob.glob(f"{D}/policies/*.yaml"):
    try:
        docs = [d for d in yaml.safe_load_all(open(f)) if d]
        pols += [d["metadata"]["name"] for d in docs]
    except Exception as e:
        print("unparseable", f, e)
print(len(pols), "policies")
out = open(f"{D}/results/kyverno.jsonl", "w")
for c in json.load(open(f"{D}/labels.json")):
    p = subprocess.run([f"{D}/bin/kyverno", "apply", f"{D}/policies/", "--resource", f"{D}/manifests/{c['id']}.yaml", "--policy-report", "--output-format", "json", "--continue-on-fail"], capture_output=True, text=True)
    try:
        rep = json.loads(p.stdout[p.stdout.index("{"):])
    except Exception:
        print("no report", c["id"], p.stderr[:200]); continue
    for r in rep.get("results", []):
        out.write(json.dumps({"id": c["id"], "policy": r["policy"], "rule": r["policy"].split("-")[0].upper(), "result": r["result"], "message": r.get("message", "")[:200]}) + "\n")
    if p.stderr.strip(): print(c["id"], "stderr:", p.stderr.strip()[:200])
out.close()
