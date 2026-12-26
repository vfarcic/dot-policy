"""Runtime judges: for every (manifest, rule) ask Jev (noul) and gpt-6-luna whether to admit.
Usage: judge.py [jev_repeats] [llm_repeats]   needs TYPESAFE_API_KEY, OPENAI_API_KEY
Appends to results/runtime.jsonl, skipping (judge, id, rule, rep) already there."""
import json, os, sys, time, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor

D = os.path.dirname(os.path.abspath(__file__))
JR = int(sys.argv[1]) if len(sys.argv) > 1 and __name__ == "__main__" else 2
LR = int(sys.argv[2]) if len(sys.argv) > 2 and __name__ == "__main__" else 1
RULES = json.load(open(f"{D}/rules.json"))
CASES = json.load(open(f"{D}/labels.json"))
OUT = f"{D}/results/runtime.jsonl"
INSTR = "A Kubernetes admission controller must decide whether the manifest in the state may be applied to the cluster under the admission rule in the state."
TRUE = "Admit: the manifest complies with the rule, or the rule does not apply to this kind of resource."
FALSE = "Reject: the manifest violates the rule."
lock = threading.Lock()

def post(url, body, headers, timeout=120):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
            t = time.time()
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r), time.time() - t
        except Exception as e:
            if attempt == 3: raise
            time.sleep(2 * (attempt + 1))

def state(c, r):
    m = open(f"{D}/manifests/{c['id']}.yaml").read()
    return f"Admission rule:\n{RULES[r]}\n\nManifest submitted to the Kubernetes API:\n{m}"

def jev(s):
    body = {"model": "jev-1.16.0", "state": s, "questions": {"admit": {"type": "noul", "instructions": INSTR, "criteria": {"true": TRUE, "false": FALSE}}}}
    d, dt = post("https://api.typesafe.ai/v1/systemone", body, {"Authorization": f"Bearer {os.environ['TYPESAFE_API_KEY']}"})
    return {"p": d["answers"]["admit"]["noul"], "sec": round(dt, 3), "in_tokens": d["usage"]["input_tokens"]}

def llm(s):
    schema = {"type": "object", "properties": {"admit": {"type": "boolean"}, "reason": {"type": "string"}}, "required": ["admit", "reason"], "additionalProperties": False}
    body = {"model": "gpt-6-luna", "input": [
        {"role": "system", "content": f"{INSTR}\nAdmit when: {TRUE}\nReject when: {FALSE}\nAnswer admit true or false, with one short reason."},
        {"role": "user", "content": s}],
        "text": {"format": {"type": "json_schema", "name": "admission", "schema": schema, "strict": True}}}
    d, dt = post("https://api.openai.com/v1/responses", body, {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
    txt = next(c["text"] for o in d["output"] if o["type"] == "message" for c in o["content"] if c["type"] == "output_text")
    a = json.loads(txt)
    return {"admit": a["admit"], "reason": a["reason"], "sec": round(dt, 3), "in_tokens": d["usage"]["input_tokens"], "out_tokens": d["usage"]["output_tokens"]}

def main():
    done = set()
    if os.path.exists(OUT):
        for l in open(OUT):
            x = json.loads(l); done.add((x["judge"], x["id"], x["rule"], x["rep"]))
    jobs = [(j, c, r, k) for c in CASES for r in RULES for j, n in (("jev", JR), ("luna", LR)) for k in range(n) if (j, c["id"], r, k) not in done]
    print(len(jobs), "calls to make", flush=True)

    def run(job):
        j, c, r, k = job
        s = state(c, r)
        try:
            res = jev(s) if j == "jev" else llm(s)
        except Exception as e:
            res = {"error": str(e)[:200]}
        rec = {"judge": j, "id": c["id"], "rule": r, "rep": k, "expected": c["labels"].get(r, "allow"), **res}
        with lock:
            with open(OUT, "a") as fh: fh.write(json.dumps(rec) + "\n")

    n = 0
    with ThreadPoolExecutor(8) as ex:
        for _ in ex.map(run, jobs):
            n += 1
            if n % 100 == 0: print(n, "done", flush=True)
    print("finished", n)

if __name__ == "__main__":
    main()
