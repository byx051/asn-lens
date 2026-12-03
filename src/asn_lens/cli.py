import argparse
import ipaddress
import json
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import __version__

UA = {"User-Agent": f"asn-lens/{__version__}", "Accept": "application/rdap+json, application/json"}
C = {"dim": "\033[2m", "b": "\033[1m", "g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "x": "\033[0m"}

HOSTING_HINTS = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "linode", "akamai", "ovh", "hetzner",
                 "vultr", "contabo", "oracle", "alibaba", "tencent", "cloudflare", "fastly", "leaseweb", "choopa", "scaleway",
                 "m247", "datacamp", "hostinger", "ionos", "godaddy", "namecheap", "hosting", "server", "datacenter", "colo")
CDN_HINTS = ("cloudflare", "fastly", "akamai", "cloudfront", "edgecast", "incapsula", "imperva", "sucuri", "stackpath", "bunny")


def http_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or UA)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    except Exception:
        return None


def doh(name, rtype):
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    data = http_json(f"https://cloudflare-dns.com/dns-query?{q}", {"User-Agent": UA["User-Agent"], "Accept": "application/dns-json"})
    if not data:
        return []
    want = {"A": 1, "AAAA": 28, "PTR": 12, "TXT": 16}[rtype]
    return [a["data"].strip('"').rstrip(".") for a in data.get("Answer", []) if a.get("type") == want]


def reverse_name(ip):
    return ipaddress.ip_address(ip).reverse_pointer


def cymru_name(ip, kind="origin"):
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + f".{kind}.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + f".{kind}6.asn.cymru.com"


def parse_cymru_origin(txt):
    parts = [p.strip() for p in txt.split("|")]
    if len(parts) < 5:
        return None
    return {"asn": parts[0].split()[0], "prefix": parts[1], "country": parts[2], "registry": parts[3], "allocated": parts[4]}


def parse_cymru_as(txt):
    parts = [p.strip() for p in txt.split("|")]
    return parts[4] if len(parts) >= 5 else None


def vcard_get(entity, key):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == key:
            v = item[3]
            return " ".join(v) if isinstance(v, list) else v
    return None


def walk_entities(entities, out=None):
    out = out if out is not None else []
    for e in entities or []:
        out.append(e)
        walk_entities(e.get("entities"), out)
    return out


def parse_rdap(data):
    if not data:
        return {}
    ents = walk_entities(data.get("entities"))
    abuse = None
    org = None
    for e in ents:
        roles = e.get("roles") or []
        if "abuse" in roles and not abuse:
            abuse = vcard_get(e, "email")
        if ("registrant" in roles or "administrative" in roles) and not org:
            org = vcard_get(e, "fn")
    cidr = None
    if data.get("cidr0_cidrs"):
        c = data["cidr0_cidrs"][0]
        cidr = f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
    elif data.get("startAddress") and data.get("endAddress"):
        try:
            nets = list(ipaddress.summarize_address_range(ipaddress.ip_address(data["startAddress"]), ipaddress.ip_address(data["endAddress"])))
            cidr = str(nets[0]) if len(nets) == 1 else f"{data['startAddress']} - {data['endAddress']}"
        except ValueError:
            cidr = None
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events") or []}
    return {"net_name": data.get("name"), "net_range": cidr, "org": org, "abuse": abuse, "country": data.get("country"),
            "registered": events.get("registration"), "updated": events.get("last changed")}


def classify(org, asname, ptr):
    blob = " ".join(x for x in (org, asname, ptr) if x).lower()
    tags = []
    if any(h in blob for h in CDN_HINTS):
        tags.append("cdn")
    if any(h in blob for h in HOSTING_HINTS):
        tags.append("hosting")
    if ptr and any(w in ptr.lower() for w in ("dsl", "dynamic", "dyn", "pool", "dhcp", "cable", "fiber", "ftth", "broadband", "cust", "client")):
        tags.append("residential")
    return tags


def lookup_ip(ip):
    r = {"ip": ip}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        r["error"] = "not an ip"
        return r
    if not addr.is_global:
        r["error"] = "private or reserved address, nothing public to look up"
        return r
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_ptr = ex.submit(doh, reverse_name(ip), "PTR")
        f_origin = ex.submit(doh, cymru_name(ip), "TXT")
        f_rdap = ex.submit(http_json, f"https://rdap.org/ip/{ip}")
        ptr, origin, rdap = f_ptr.result(), f_origin.result(), f_rdap.result()
    r["ptr"] = ptr[0] if ptr else None
    cands = [x for x in (parse_cymru_origin(t) for t in origin) if x]
    o = max(cands, key=lambda x: int(x["prefix"].split("/")[-1]) if "/" in x["prefix"] else 0) if cands else None
    if o:
        r.update(o)
        asn_txt = doh(f"AS{o['asn']}.asn.cymru.com", "TXT")
        r["as_name"] = parse_cymru_as(asn_txt[0]) if asn_txt else None
    r.update({k: v for k, v in parse_rdap(rdap).items() if v and not r.get(k)})
    if r.get("ptr"):
        fwd = doh(r["ptr"], "AAAA" if addr.version == 6 else "A")
        r["ptr_confirmed"] = ip in fwd
    r["tags"] = classify(r.get("org") or r.get("net_name"), r.get("as_name"), r.get("ptr"))
    return r


def resolve_target(target):
    t = target.strip().lower()
    for p in ("https://", "http://"):
        if t.startswith(p):
            t = t[len(p):]
    t = t.split("/")[0]
    try:
        ipaddress.ip_address(t.strip("[]"))
        return t.strip("[]"), [t.strip("[]")]
    except ValueError:
        pass
    host = t.split(":")[0]
    return host, doh(host, "A") + doh(host, "AAAA")


def paint(s, c, on):
    return f"{C[c]}{s}{C['x']}" if on else s


def render(target, results, color):
    out = [f"\n{paint('asn-lens', 'b', color)} > {target}"]
    if not results:
        out.append(paint("  does not resolve", "r", color))
    asns = {}
    for r in results:
        out.append("")
        out.append(f"  {paint(r['ip'], 'b', color)}" + (f"  {paint(' '.join(r['tags']), 'y', color)}" if r.get("tags") else ""))
        if r.get("error"):
            out.append(paint(f"    {r['error']}", "dim", color))
            continue
        rows = [
            ("ptr", (r.get("ptr") or "none") + ("" if r.get("ptr_confirmed") is None else (" (forward confirmed)" if r["ptr_confirmed"] else " (does not resolve back)"))),
            ("asn", f"AS{r['asn']}  {r.get('as_name') or ''}".strip() if r.get("asn") else None),
            ("prefix", r.get("prefix")),
            ("network", " ".join(x for x in (r.get("net_name"), r.get("net_range")) if x) or None),
            ("org", r.get("org")),
            ("country", r.get("country")),
            ("registry", " ".join(x for x in (r.get("registry"), r.get("allocated") and f"allocated {r['allocated']}") if x) or None),
            ("abuse", r.get("abuse")),
        ]
        for k, v in rows:
            if v:
                out.append(f"    {paint(k.ljust(9), 'dim', color)}{v}")
        if r.get("asn"):
            asns.setdefault(r["asn"], r.get("as_name"))
    if len(asns) > 1:
        out.append("")
        out.append(paint(f"  spread over {len(asns)} networks: ", "dim", color) + ", ".join(f"AS{a}" for a in asns))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="asn-lens", description="who owns an ip or domain: asn, prefix, network, abuse contact and reverse dns")
    ap.add_argument("targets", nargs="*", help="ips, domains or urls")
    ap.add_argument("-f", "--file", help="read targets from a file, one per line")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-V", "--version", action="version", version=f"asn-lens {__version__}")
    a = ap.parse_args(argv)
    targets = list(a.targets)
    if a.file:
        with open(a.file) as fh:
            targets += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    if not targets:
        ap.error("give at least one ip or domain")
    color = sys.stdout.isatty() and not a.no_color and not a.json
    report = []
    for t in targets:
        host, ips = resolve_target(t)
        with ThreadPoolExecutor(max_workers=8) as ex:
            res = list(ex.map(lookup_ip, ips[:8]))
        report.append({"target": host, "results": res})
        if not a.json:
            print(render(host, res, color))
    if a.json:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
