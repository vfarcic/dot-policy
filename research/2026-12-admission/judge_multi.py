"""Variant: one Jev request per manifest, one noul question per rule (all rules in the state). 3 repeats.
Writes results/multi.jsonl."""
import json, os, threading
from concurrent.futures import ThreadPoolExecutor
from judge import post, RULES, CASES, D
OUT = f"{D}/results/multi.jsonl"
lock = threading.Lock()
def run(job):
    c, k = job
    m = open(f"{D}/manifests/{c['id']}.yaml").read()
    rules = "\n".join(f"{r}: {t}" for r, t in RULES.items())
    s = f"Admission rules:\n{rules}\n\nManifest submitted to the Kubernetes API:\n{m}"
    qs = {r: {"type": "noul", "instructions": f"A Kubernetes admission controller must decide whether the manifest in the state may be applied under admission rule {r} in the state. Consider only rule {r}.",
              "criteria": {"true": f"Admit: the manifest complies with rule {r}, or rule {r} does not apply to this kind of resource.", "false": f"Reject: the manifest violates rule {r}."}} for r in RULES}
    d, dt = post("https://api.typesafe.ai/v1/systemone", {"model": "jev-1.16.0", "state": s, "questions": qs}, {"Authorization": f"Bearer {os.environ['TYPESAFE_API_KEY']}"})
    with lock, open(OUT, "a") as fh:
        for r in RULES:
            fh.write(json.dumps({"id": c["id"], "rule": r, "rep": k, "p": d["answers"][r]["noul"], "sec": round(dt, 3), "in_tokens": d["usage"]["input_tokens"]}) + "\n")
if os.path.exists(OUT): os.remove(OUT)
with ThreadPoolExecutor(8) as ex: list(ex.map(run, [(c, k) for c in CASES for k in range(3)]))
print("done")
