#!/usr/bin/env python3
"""Append-only cross-repository SHA-256 Hash Slot pairing.

Inventory JSON schema:
{"schema":"NEBULA_REPOSITORY_SLOT_INVENTORY_V1","repositories":[
 {"repository":"owner/repo","slots":[{"slot_id":"sha256-slot:<64hex>","sha256":"<64hex>"}]}]}
Pairs every slot in each repository with every slot in every OTHER repository.
Original slot digests are immutable. Pair keys and one snapshot Loop Key are
new derived hashes. Requires an inventory built from actual manifests.
"""
import argparse, hashlib, json, os, re, sys
from pathlib import Path
H=re.compile(r"^[0-9a-f]{64}$")
PD=b"NEBULA_CROSS_REPOSITORY_SLOT_PAIR_V1\0"
LD=b"NEBULA_CROSS_REPOSITORY_SLOT_LOOP_V1\0"
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def load(p):
 d=json.loads(Path(p).read_bytes())
 if d.get("schema")!="NEBULA_REPOSITORY_SLOT_INVENTORY_V1" or not isinstance(d.get("repositories"),list): raise ValueError("FAIL_CLOSED: inventory schema")
 rs={}
 for r in d["repositories"]:
  n=r.get("repository"); ss=r.get("slots")
  if not isinstance(n,str) or "/" not in n or n in rs or not isinstance(ss,list): raise ValueError("FAIL_CLOSED: repository identity/list")
  vals={}
  for s in ss:
   h=s.get("sha256","")
   if not isinstance(h,str) or not H.fullmatch(h) or s.get("slot_id")!="sha256-slot:"+h or h in vals: raise ValueError("FAIL_CLOSED: invalid/duplicate slot in "+n)
   vals[h]={"slot_id":"sha256-slot:"+h,"sha256":h}
  rs[n]=[vals[k] for k in sorted(vals)]
 if len(rs)<2: raise ValueError("FAIL_CLOSED: need at least two repositories")
 norm={"schema":"NEBULA_REPOSITORY_SLOT_INVENTORY_V1","repositories":[{"repository":n,"slots":rs[n]} for n in sorted(rs)]}
 return norm,sha(canon(norm))
def pair(a,b):
 x=sorted([a,b])
 obj={"left_repository":x[0][0],"left_sha256":x[0][1],"right_repository":x[1][0],"right_sha256":x[1][1]}
 return obj,sha(PD+canon(obj))
def verify_pairs(p):
 known={}
 if not p.exists(): return known
 for i,line in enumerate(p.read_text().splitlines(),1):
  r=json.loads(line); obj={k:r.get(k) for k in ("left_repository","left_sha256","right_repository","right_sha256")}
  if obj["left_repository"]==obj["right_repository"] or not H.fullmatch(str(obj["left_sha256"])) or not H.fullmatch(str(obj["right_sha256"])): raise ValueError("FAIL_CLOSED: pair sources line "+str(i))
  if (obj["left_repository"],obj["left_sha256"]) >= (obj["right_repository"],obj["right_sha256"]): raise ValueError("FAIL_CLOSED: pair ordering")
  h=sha(PD+canon(obj))
  if r.get("pair_sha256")!=h or r.get("pair_id")!="cross-repo-pair:"+h or (h in known and known[h]!=obj): raise ValueError("FAIL_CLOSED: pair ledger tamper/rebind")
  known[h]=obj
 return known
def verify_loops(p):
 known={}
 if not p.exists(): return known
 for line in p.read_text().splitlines():
  r=json.loads(line); hs=r.get("pair_sha256s"); inv=r.get("inventory_sha256")
  if not isinstance(hs,list) or hs!=sorted(hs) or not isinstance(inv,str) or not H.fullmatch(inv) or any(not isinstance(x,str) or not H.fullmatch(x) for x in hs): raise ValueError("FAIL_CLOSED: loop ledger schema")
  h=sha(LD+bytes.fromhex(inv)+b"".join(bytes.fromhex(x) for x in hs))
  if r.get("loop_sha256")!=h or r.get("loop_id")!="cross-repo-loop:"+h or (h in known and known[h]!=(inv,hs)): raise ValueError("FAIL_CLOSED: loop ledger tamper/rebind")
  known[h]=(inv,hs)
 return known
def append(p,rows):
 if rows:
  p.parent.mkdir(parents=True,exist_ok=True)
  with p.open("ab") as f:
   for r in rows: f.write(canon(r)+b"\n")
   f.flush(); os.fsync(f.fileno())
def main():
 a=argparse.ArgumentParser(); a.add_argument("--inventory",required=True); a.add_argument("--output-dir",default="audit-output"); a.add_argument("--max-pairs",type=int,default=1000000); a.add_argument("--dry-run",action="store_true"); z=a.parse_args()
 if z.max_pairs<1: raise ValueError("FAIL_CLOSED: max-pairs")
 inv,ih=load(z.inventory); rs=inv["repositories"]; total=sum(len(r["slots"]) for r in rs)
 count=total*(total-1)//2-sum(len(r["slots"])*(len(r["slots"])-1)//2 for r in rs)
 if count>z.max_pairs: raise ValueError(f"FAIL_CLOSED: {count} pairs exceeds limit {z.max_pairs}; no writes")
 out=Path(z.output_dir); pf=out/"cross_repository_slot_pairs.jsonl"; lf=out/"cross_repository_loop_keys.jsonl"
 old=verify_pairs(pf); oldloops=verify_loops(lf); pending=[]; hs=[]
 for i,l in enumerate(rs):
  for r in rs[i+1:]:
   for x in l["slots"]:
    for y in r["slots"]:
     obj,h=pair((l["repository"],x["sha256"]),(r["repository"],y["sha256"])); hs.append(h)
     if h in old and old[h]!=obj: raise ValueError("FAIL_CLOSED: pair identity conflict")
     if h not in old: pending.append({"schema":"NEBULA_CROSS_REPOSITORY_SLOT_PAIR_V1","pair_id":"cross-repo-pair:"+h,**obj,"pair_sha256":h,"inventory_sha256":ih})
 hs.sort(); loop=sha(LD+bytes.fromhex(ih)+b"".join(bytes.fromhex(x) for x in hs))
 if loop in oldloops and oldloops[loop]!=(ih,hs): raise ValueError("FAIL_CLOSED: loop identity conflict")
 loops=[] if loop in oldloops else [{"schema":"NEBULA_CROSS_REPOSITORY_SLOT_LOOP_V1","loop_id":"cross-repo-loop:"+loop,"inventory_sha256":ih,"repository_count":len(rs),"slot_count":total,"cross_repository_pair_count":count,"pair_sha256s":hs,"loop_sha256":loop}]
 result={"repository_count":len(rs),"slot_count":total,"cross_repository_pair_count":count,"new_pair_records":len(pending),"new_loop_records":len(loops),"inventory_sha256":ih,"loop_sha256":loop,"dry_run":z.dry_run}
 if not z.dry_run:
  append(pf,pending); append(lf,loops); verify_pairs(pf); verify_loops(lf)
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
 try: main()
 except (OSError,ValueError,KeyError,TypeError,json.JSONDecodeError) as e: print(str(e),file=sys.stderr); sys.exit(2)
