"""Generate an isolated candidate rules tree. Never writes tracked rules."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import yaml
from .rule_sources import load_sources, fetch_https, SourceError
from .rule_format import decode_rules, render_rules, RuleError

STASH_URL="https://raw.githubusercontent.com/efremych/mrs-rules/main/config/Stash.yaml"

class BuildError(ValueError):
    pass

def covers(parent, child):
    return child==parent or child.endswith("."+parent)

def compatibility_ads(full: set[str], exceptions: set[str]):
    """Drop any blocked rule overlapping an exception; report overbroad drops."""
    exclusions=[r.split(",",1) for r in exceptions]
    result=set()
    collisions=[]
    for rule in sorted(full):
        typ,domain=rule.split(",",1)
        if typ not in ("DOMAIN","DOMAIN-SUFFIX"):
            raise BuildError("Unsupported advertisement rule")
        matched=False
        for etyp, ex in exclusions:
            if etyp not in ("DOMAIN","DOMAIN-SUFFIX"):
                raise BuildError("Unsupported exception rule")
            if typ=="DOMAIN":
                intersects=domain==ex or (etyp=="DOMAIN-SUFFIX" and covers(ex,domain))
                whole=intersects
            else:
                intersects=covers(domain,ex) or (etyp=="DOMAIN-SUFFIX" and covers(ex,domain))
                whole=etyp=="DOMAIN-SUFFIX" and covers(ex,domain)
            if intersects:
                matched=True
                if not whole:
                    collisions.append(rule)
                break
        if not matched:
            result.add(rule)
    return result, sorted(set(collisions))

def assemble(mapping, raw: dict[str, set[str]]):
    outputs={}
    for name, keys in mapping["outputs"].items():
        if not re.fullmatch(r"[a-z0-9_]+",name) or not keys:
            raise BuildError("Invalid output mapping")
        outputs[name]=set().union(*(raw[k] for k in keys))
    if "adlist" in outputs or "cdn_merged" in outputs:
        raise BuildError("Reserved output name")
    outputs["adlist"], warnings=compatibility_ads(outputs["adlist_full"],outputs["exclude_ads"])
    asns=set()
    for asn in mapping.get("asn",[]):
        if type(asn) is not int or not 1<=asn<=4294967295:
            raise BuildError("Invalid ASN")
        asns.add(f"IP-ASN,{asn}")
    outputs["cdn_merged"]=set().union(asns,*(outputs[k] for k in mapping["cdn"]))
    for name, rules in outputs.items():
        if not rules:
            raise BuildError(f"Empty generated list: {name}")
    return outputs,warnings

def validate_counts(current, previous, max_drop, allow_drop=False):
    if not 0<=max_drop<1:
        raise BuildError("Invalid shrink threshold")
    drops=[]
    for key, old in sorted(previous.items()):
        if type(old) is not int or old<0:
            raise BuildError("Invalid baseline counts")
        new=current.get(key,0)
        if old and (old-new)/old>max_drop:
            drops.append({"source":key,"old":old,"new":new})
    if drops and not allow_drop:
        raise BuildError("Source shrink threshold exceeded: "+json.dumps(drops))
    return drops

def _body(path):
    if not path.is_file():
        return set()
    return {s.strip() for s in path.read_text(encoding="utf-8-sig").splitlines()
            if s.strip() and not s.lstrip().startswith("#")}

def _write_json(path, data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8")

def build(stash_path: Path, map_path: Path, baseline_dir: Path, out_dir: Path,
          mihomo: Path, max_drop=.25, allow_drop=False):
    stash_path,map_path,baseline_dir,out_dir=map(Path,(stash_path,map_path,baseline_dir,out_dir))
    if out_dir.exists():
        raise BuildError("Candidate path already exists; choose a fresh path")
    if baseline_dir.resolve()==out_dir.resolve() or baseline_dir.resolve() in out_dir.resolve().parents:
        raise BuildError("Candidate must be outside baseline directory")
    if not baseline_dir.is_dir():
        raise BuildError("Baseline directory not found")
    if not 0<=max_drop<1:
        raise BuildError("Invalid shrink threshold")
    stash_bytes=stash_path.read_bytes()
    map_text=map_path.read_text(encoding="utf-8")
    mapping=yaml.safe_load(map_text)
    sources=load_sources(stash_bytes.decode("utf-8"),map_text)
    counts={}
    info={}
    raw={}
    out_dir.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".build-rules-",dir=out_dir.parent) as temp:
        temp=Path(temp)
        for i,(key,source) in enumerate(sources.items()):
            path=temp/f"feed-{i}"
            digest=fetch_https(source.url,path)
            rules=decode_rules(source,path,mihomo)
            raw[key]=rules
            counts[key]=len(rules)
            kinds=Counter(r.split(",",1)[0] for r in rules)
            for kind, count in kinds.items():
                counts[f"{key}#{kind}"]=count
            info[key]={"url":source.url,"behavior":source.behavior,"format":source.format,
                       "sha256":digest,"count":len(rules),"types":dict(kinds)}
        previous_path=baseline_dir.parent/"source-counts.json"
        previous=json.loads(previous_path.read_text()) if previous_path.is_file() else {}
        drops=validate_counts(counts,previous,max_drop,allow_drop)
        outputs,collisions=assemble(mapping,raw)
        candidate=temp/"candidate"
        rules_dir=candidate/"rules"
        rules_dir.mkdir(parents=True)
        comparison={}
        for name,rules in sorted(outputs.items()):
            new=rules_dir/f"{name}.list"
            old=baseline_dir/new.name
            old_rules=_body(old)
            new.write_text(render_rules(name,rules),encoding="utf-8")
            comparison[name]={"old":len(old_rules),"new":len(rules),"added":len(rules-old_rules),
                              "removed":len(old_rules-rules),"changed":old_rules!=rules,
                              "shrink_warning":bool(old_rules and (len(old_rules)-len(rules))/len(old_rules)>max_drop)}
        report={"stash_sha256":hashlib.sha256(stash_bytes).hexdigest(),
                "verified_source_baseline":bool(previous),"threshold":max_drop,
                "override_requested":allow_drop,"source_drops":drops,"sources":info,
                "compatibility_overbroad_exclusions":collisions,"outputs":comparison,
                "publish_ready":False}
        _write_json(candidate/"source-counts.json",counts)
        _write_json(candidate/"report.json",report)
        candidate.rename(out_dir)
        return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stash",type=Path)
    parser.add_argument("--map",type=Path,default=Path(__file__).with_name("rules-map.yaml"))
    parser.add_argument("--baseline",type=Path,default=Path("rules"))
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--mihomo",type=Path,required=True)
    parser.add_argument("--max-drop",type=float,default=.25)
    parser.add_argument("--allow-drop",action="store_true",help="Report explicit dry-run threshold override")
    args=parser.parse_args()
    try:
        with tempfile.TemporaryDirectory() as d:
            stash=args.stash
            if stash is None:
                stash=Path(d)/"Stash.yaml"
                fetch_https(STASH_URL,stash,max_bytes=2*1024*1024)
            report=build(stash,args.map,args.baseline,args.out,args.mihomo,args.max_drop,args.allow_drop)
        print(f"Candidate: {len(report['outputs'])} lists; {len(report['sources'])} sources; no publication.")
        for k, s in report["outputs"].items():
            print(f"{k}: {s['old']} -> {s['new']} (+{s['added']} / -{s['removed']})"+
                  (" WARNING shrink" if s["shrink_warning"] else ""))
    except (BuildError, SourceError, RuleError, OSError, ValueError, KeyError) as e:
        print(f"Build failed: {e}",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(main())
