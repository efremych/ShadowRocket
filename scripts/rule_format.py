"""Loss-aware translation from Mihomo provider records to Shadowrocket rules."""
import ipaddress
from pathlib import Path
import re
import subprocess
import tempfile
from .rule_sources import Source

class RuleError(ValueError):
    pass

def domain_ascii(domain: str, *, allow_single=False) -> str:
    if domain.endswith("."):
        domain=domain[:-1]
    if not domain.isascii():
        raise RuleError("Non-ASCII domain; explicit IDNA conversion required")
    value=domain.lower()
    labels=value.split(".")
    # DNS records may contain underscores; no wildcards or regex here.
    if len(value)>253 or (len(labels)<2 and not allow_single) or any(not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?",x) for x in labels):
        raise RuleError("Unsupported or invalid domain: "+repr(domain[:100]))
    return value

def parse_rules(text: str, behavior: str) -> set[str]:
    if behavior not in ("domain","ipcidr"):
        raise RuleError("Unsupported rule behavior")
    rules=set()
    for number, line in enumerate(text.splitlines(),1):
        s=line.strip().lstrip("\ufeff")
        if not s or s.startswith("#"):
            continue
        try:
            if behavior=="domain":
                if s.startswith("+."):
                    rules.add("DOMAIN-SUFFIX,"+domain_ascii(s[2:],allow_single=True))
                elif s.startswith("DOMAIN-SUFFIX,"):
                    rules.add("DOMAIN-SUFFIX,"+domain_ascii(s.split(",",1)[1],allow_single=True))
                elif s.startswith("DOMAIN,"):
                    rules.add("DOMAIN,"+domain_ascii(s.split(",",1)[1]))
                else:
                    rules.add("DOMAIN,"+domain_ascii(s))
            else:
                value=s
                requested=None
                if s.startswith(("IP-CIDR,","IP-CIDR6,")):
                    requested,value=s.split(",",1)
                if "," in value or "/" not in value:
                    raise RuleError("CIDR modifier or missing prefix not supported")
                network=ipaddress.ip_network(value,strict=True)
                kind="IP-CIDR" if network.version==4 else "IP-CIDR6"
                if requested is not None and requested!=kind:
                    raise RuleError("CIDR family mismatch")
                rules.add(f"{kind},{network}")
        except ValueError as e:
            raise RuleError(f"Line {number}: {e}") from None
    if not rules:
        raise RuleError("Provider contains no rules")
    return rules

def decode_rules(source: Source, path: Path, mihomo: Path) -> set[str]:
    try:
        if source.format=="text":
            return parse_rules(path.read_text(encoding="utf-8-sig"),source.behavior)
        if source.format!="mrs":
            raise RuleError("Unsupported input format")
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"decoded.txt"
            result=subprocess.run([str(mihomo.resolve()),"convert-ruleset",source.behavior,"mrs",
                                   str(path.resolve()),str(output)],capture_output=True,timeout=180)
            if result.returncode or not output.is_file():
                raise RuleError(f"Mihomo conversion failed for {source.key} (exit {result.returncode})")
            return parse_rules(output.read_text(encoding="utf-8-sig"),source.behavior)
    except RuleError as e:
        raise RuleError(f"{source.key}: {e}") from None
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as e:
        raise RuleError(f"Cannot decode {source.key}: {type(e).__name__}") from None

def render_rules(name: str, rules: set[str]) -> str:
    if not re.fullmatch(r"[a-z0-9_]+",name):
        raise RuleError("Invalid output name")
    order={"DOMAIN":0,"DOMAIN-SUFFIX":1,"IP-CIDR":2,"IP-CIDR6":3,"IP-ASN":4}
    totals={k:0 for k in order}
    for rule in rules:
        kind,sep,value=rule.partition(",")
        if not sep or kind not in order or not value:
            raise RuleError("Invalid rendered rule")
        totals[kind]+=1
    header=[f"# NAME: {name}","# GENERATED: build-rules (do not edit)",
            "# REPO: https://github.com/efremych/ShadowRocket",
            *[f"# {k}: {v}" for k,v in totals.items() if v],f"# TOTAL: {len(rules)}",""]
    return "\n".join(header+sorted(rules,key=lambda x:(order[x.split(",",1)[0]],x)))+"\n"
