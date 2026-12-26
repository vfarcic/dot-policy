"""Compile-time alternative: an LLM writes Kyverno policies per kind from the plain-language rules and the kind's schema.
Usage: compile.py   needs OPENAI_API_KEY. Writes policies/<kind>.yaml and results/compile.jsonl."""
import json, os, glob, re, yaml, time
from concurrent.futures import ThreadPoolExecutor
from judge import post, RULES, CASES

D = os.path.dirname(os.path.abspath(__file__))
MODEL = "gpt-6.2-sol"

def flat(s, p, out):
    t = s.get("type", "object")
    desc = (s.get("description") or "").replace("\n", " ")[:120]
    if t == "object" and "properties" in s:
        for k, v in s["properties"].items(): flat(v, f"{p}.{k}", out)
    elif t == "array" and isinstance(s.get("items"), dict) and "properties" in s["items"]:
        for k, v in s["items"]["properties"].items(): flat(v, f"{p}[].{k}", out)
    else:
        out.append(f"{p}: {t}" + (f"  # {desc}" if desc else ""))

SCH = {}
for f in glob.glob(f"{D}/crds/*.yaml"):
    d = yaml.safe_load(open(f))
    for v in d["spec"]["versions"]:
        out = []
        flat(v["schema"]["openAPIV3Schema"]["properties"]["spec"], "spec", out)
        SCH[(f'{d["spec"]["group"]}/{v["name"]}', d["spec"]["names"]["kind"])] = "\n".join(l for l in out if ".initProvider." not in l)

kinds = sorted({(c["apiVersion"], c["kind"]) for c in CASES})
RULE_TXT = "\n".join(f"{k}: {v}" for k, v in RULES.items())
SYS = """You are a platform engineer. You turn a company's plain-language admission rules into Kyverno ClusterPolicies for one Kubernetes kind at a time, using the kind's schema.
Write policies for Kyverno 1.17 (kyverno.io/v1 ClusterPolicy, validationFailureAction: Enforce, background: false).
- One ClusterPolicy per rule that applies to this kind, named "<rule id in lowercase>-<kind in lowercase>-<short group>", e.g. "r1-bucket-s3-aws". Match the exact apiVersion group and kind.
- Skip a rule that does not apply to this kind, and say why.
- Use only fields that exist in the schema (or, for built-in kinds, in the standard Kubernetes API). Handle fields that may be absent.
- Return JSON: {"policies_yaml": "<multi-document YAML, empty string if none>", "skipped": [{"rule": "R1", "why": "..."}]}"""

def compile_kind(av, kind):
    schema = SCH.get((av, kind), "(built-in Kubernetes or Flux kind; use its standard schema)")
    user = f"Rules:\n{RULE_TXT}\n\nKind: {kind}\napiVersion: {av}\nSpec fields (path: type  # description):\n{schema}"
    fmt = {"type": "object", "properties": {"policies_yaml": {"type": "string"}, "skipped": {"type": "array", "items": {"type": "object", "properties": {"rule": {"type": "string"}, "why": {"type": "string"}}, "required": ["rule", "why"], "additionalProperties": False}}}, "required": ["policies_yaml", "skipped"], "additionalProperties": False}
    body = {"model": MODEL, "input": [{"role": "system", "content": SYS}, {"role": "user", "content": user}],
            "text": {"format": {"type": "json_schema", "name": "kyverno", "schema": fmt, "strict": True}}}
    d, dt = post("https://api.openai.com/v1/responses", body, {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"}, timeout=600)
    txt = next(c["text"] for o in d["output"] if o["type"] == "message" for c in o["content"] if c["type"] == "output_text")
    a = json.loads(txt)
    fn = re.sub(r"[^a-z0-9]+", "-", f"{kind}-{av}".lower()).strip("-")
    if a["policies_yaml"].strip():
        open(f"{D}/policies/{fn}.yaml", "w").write(a["policies_yaml"])
    return {"apiVersion": av, "kind": kind, "file": fn, "skipped": a["skipped"], "sec": round(dt, 1), "in_tokens": d["usage"]["input_tokens"], "out_tokens": d["usage"]["output_tokens"]}

os.makedirs(f"{D}/policies", exist_ok=True)
with ThreadPoolExecutor(6) as ex:
    res = list(ex.map(lambda k: compile_kind(*k), kinds))
with open(f"{D}/results/compile.jsonl", "w") as fh:
    for r in res: fh.write(json.dumps(r) + "\n")
print(len(res), "kinds;", sum(r["in_tokens"] for r in res), "in;", sum(r["out_tokens"] for r in res), "out tokens")
