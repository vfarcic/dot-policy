"""Score runtime judges (Jev, gpt-6-luna) and the compiled Kyverno policies."""
import json, os, sys, statistics as st, collections
D = os.path.dirname(os.path.abspath(__file__))
RULES = json.load(open(f"{D}/rules.json"))
CASES = {c["id"]: c for c in json.load(open(f"{D}/labels.json"))}
EXCLUDE = set(sys.argv[1].split(",")) if len(sys.argv) > 1 and sys.argv[1] else set()  # kinds missing at compile time

rt = [json.loads(l) for l in open(f"{D}/results/runtime.jsonl")]
jev = collections.defaultdict(list); luna = {}; lat = collections.defaultdict(list); reasons = {}
for x in rt:
    k = (x["id"], x["rule"])
    if x["judge"] == "jev": jev[k].append(x["p"]); lat["jev"].append(x["sec"])
    else: luna[k] = x["admit"]; lat["luna"].append(x["sec"]); reasons[k] = x["reason"]
kyv = collections.defaultdict(list)
for l in open(f"{D}/results/kyverno.jsonl"):
    x = json.loads(l); kyv[(x["id"], x["rule"])].append(x["result"])

def exp(k): return CASES[k[0]]["labels"].get(k[1], "allow")
def applies(k):  # rough: the rule could apply to this kind
    return True

def judge_fn(name, t=0.5):
    if name == "jev": return lambda k: st.mean(jev[k]) >= t
    if name == "luna": return lambda k: luna[k]
    if name == "kyverno":
        def f(k):
            if CASES[k[0]]["apiVersion"].split("/")[0] in EXCLUDE: return True
            return "fail" not in kyv.get(k, [])
        return f

def score(fn, keys):
    m = {"missed": [], "wrong_reject": [], "deny": 0, "allow": 0}
    for k in keys:
        e = exp(k)
        if e == "amb": continue
        a = fn(k)
        if e == "deny":
            m["deny"] += 1
            if a: m["missed"].append(k)
        else:
            m["allow"] += 1
            if not a: m["wrong_reject"].append(k)
    return m

keys = [(i, r) for i in CASES for r in RULES]
print(f"{len(CASES)} manifests x {len(RULES)} rules = {len(keys)} pairs\n")
best = None
for t in [0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]:
    m = score(judge_fn("jev", t), keys)
    print(f"jev t={t}: missed {len(m['missed'])}/{m['deny']}, wrong rejects {len(m['wrong_reject'])}/{m['allow']}")
print()
for name in ["jev", "luna", "kyverno"]:
    m = score(judge_fn(name), keys)
    print(f"== {name}: violations let through {len(m['missed'])}/{m['deny']}, valid pairs rejected {len(m['wrong_reject'])}/{m['allow']}")
    # per-manifest admission (all rules must admit)
    fn = judge_fn(name); bad_m = []; miss_m = []; nm_ok = nm_bad = 0
    for i, c in CASES.items():
        labs = [c["labels"].get(r, "allow") for r in RULES]
        admit = all(fn((i, r)) for r in RULES)
        if "deny" in labs:
            nm_bad += 1
            if admit: miss_m.append(i)
        elif "amb" not in labs:
            nm_ok += 1
            if not admit: bad_m.append(i)
    print(f"   per manifest: violating admitted {len(miss_m)}/{nm_bad}, clean manifests blocked {len(bad_m)}/{nm_ok}")
    g = collections.defaultdict(lambda: [0, 0, 0, 0])
    for k in keys:
        e = exp(k)
        if e == "amb": continue
        grp = CASES[k[0]]["group"]; a = fn(k)
        if e == "deny": g[grp][0] += 1; g[grp][1] += a
        else: g[grp][2] += 1; g[grp][3] += (not a)
    print("   by group (missed/deny, wrong/allow):", ", ".join(f"{k} {v[1]}/{v[0]} {v[3]}/{v[2]}" for k, v in sorted(g.items())))
    print("   missed:", " ".join(f"{i}:{r}" for i, r in m["missed"]))
    print("   wrong rejects:", " ".join(f"{i}:{r}" for i, r in m["wrong_reject"]))
    amb = [(k, fn(k)) for k in keys if exp(k) == "amb"]
    print("   ambiguous (admit?):", " ".join(f"{i}:{r}={'Y' if a else 'N'}" for (i, r), a in amb))
    print()

# Jev score shape and stability
allow_p = [st.mean(v) for k, v in jev.items() if exp(k) == "allow"]
deny_p = [st.mean(v) for k, v in jev.items() if exp(k) == "deny"]
q = lambda xs, f: sorted(xs)[int(f * (len(xs) - 1))]
print(f"jev p on allow pairs: min {min(allow_p):.2f} p05 {q(allow_p,.05):.2f} median {st.median(allow_p):.2f}")
print(f"jev p on deny pairs:  median {st.median(deny_p):.2f} p95 {q(deny_p,.95):.2f} max {max(deny_p):.2f}")
spread = [max(v) - min(v) for v in jev.values()]
flip = sum(1 for v in jev.values() if len({p >= .5 for p in v}) > 1)
print(f"jev repeat spread: max {max(spread):.2f}, pairs that flip at 0.5: {flip}/{len(jev)}")
for n in ["jev", "luna"]:
    xs = lat[n]; print(f"latency {n}: p50 {st.median(xs):.2f}s p95 {q(xs,.95):.2f}s")
tok = [x["in_tokens"] for x in rt if x["judge"] == "jev"]
print(f"jev input tokens per call: median {st.median(tok)}; cost for all {len(tok)} calls ${sum(tok)*0.042/1e6:.4f}")
