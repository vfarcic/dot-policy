import json, collections, statistics as st, sys
D=sys.argv[1]
RULES=json.load(open(f"{D}/rules.json")); CASES={c["id"]:c for c in json.load(open(f"{D}/labels.json"))}
jev=collections.defaultdict(list); luna={}; reason={}
for l in open(f"{D}/results/runtime.jsonl"):
    x=json.loads(l); k=(x["id"],x["rule"])
    if x["judge"]=="jev": jev[k].append(x["p"])
    else: luna[k]=x["admit"]; reason[k]=x["reason"]
exp=lambda k: CASES[k[0]]["labels"].get(k[1],"allow")
keys=[(i,r) for i in CASES for r in RULES]
print("pair level (mean of 3 Jev runs)")
for t in [0.5,0.6,0.7,0.8,0.9]:
    miss=fb=toLLM=overturn_bad=0; jm=0
    for k in keys:
        e=exp(k)
        if e=="amb": continue
        jadmit=st.mean(jev[k])>=t
        final = True if jadmit else luna[k]
        if not jadmit: toLLM+=1
        if e=="deny":
            if jadmit: jm+=1
            if final: miss+=1
            if not jadmit and luna[k]: overturn_bad+=1
        else:
            if not final: fb+=1
    print(f" t={t}: to LLM {toLLM}/673, missed {miss}/59 (Jev {jm}, LLM wrongly overturned {overturn_bad}), still wrongly blocked {fb}/614")
# per manifest: manifest goes to LLM if any rule rejected by Jev
print("manifest level")
for t in [0.5,0.6,0.7,0.8,0.9]:
    toLLM=miss=fb=nd=na=0
    for i,c in CASES.items():
        labs=[exp((i,r)) for r in RULES]
        jrej=[r for r in RULES if st.mean(jev[(i,r)])<t]
        if jrej: toLLM+=1
        admit=all((st.mean(jev[(i,r)])>=t) or luna[(i,r)] for r in RULES)
        if "deny" in labs:
            nd+=1; miss+=admit
        elif "amb" not in labs:
            na+=1; fb+= (not admit)
    print(f" t={t}: to LLM {toLLM}/{len(CASES)}, violating admitted {miss}/{nd}, clean blocked {fb}/{na}")
# single-run worst case: any violation admitted by ANY single Jev run
flip=[k for k in keys if exp(k)=="deny" and max(jev[k])>=0.5]
print("violations admitted by at least one single Jev run at 0.5:",len(flip),[ (k,jev[k]) for k in flip])
for t in [0.6,0.7,0.8]:
    print(f" at {t}:",sum(1 for k in keys if exp(k)=="deny" and max(jev[k])>=t))
# which false blocks remain at 0.8
t=0.8
print("remaining false blocks at 0.8:")
for k in keys:
    if exp(k)=="allow" and st.mean(jev[k])<t and not luna[k]: print(" ",k, round(st.mean(jev[k]),2), reason[k][:110])
print("missed at 0.8:")
for k in keys:
    if exp(k)=="deny" and (st.mean(jev[k])>=t or luna[k]): print(" ",k, jev[k], luna[k], CASES[k[0]]["note"][:80])
