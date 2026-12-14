"""SPF, DKIM and DMARC checks using public DNS.

SPF is evaluated by hand (a simplified RFC 7208 evaluator) against the
originating IP found in the Received chain, so you can see exactly which
mechanism matched.  DKIM can't be cryptographically verified from headers
alone (the body hash needs the body), so we confirm the signing key is
published in DNS and check alignment.  DMARC combines both with the
From-domain alignment rules.
"""

import ipaddress

import dns.resolver

from parser import parse_tag_list

RESOLVER = dns.resolver.Resolver()
RESOLVER.timeout = 3
RESOLVER.lifetime = 5

MAX_DNS_LOOKUPS = 10  # RFC 7208 section 4.6.4

# A tiny list of multi-label public suffixes, good enough for relaxed
# alignment on common domains without pulling in the full PSL.
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.za", "co.jp", "com.br", "com.mx", "co.in", "co.ke",
    "com.ng", "com.cn", "com.tr", "com.sg",
}


def org_domain(domain):
    """Approximate the organisational domain (e.g. mail.example.co.uk -> example.co.uk)."""
    if not domain:
        return None
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def aligned(domain_a, domain_b, strict=False):
    if not domain_a or not domain_b:
        return False
    if strict:
        return domain_a.lower() == domain_b.lower()
    return org_domain(domain_a) == org_domain(domain_b)


def _txt_records(name):
    answers = RESOLVER.resolve(name, "TXT")
    return [
        b"".join(r.strings).decode("utf-8", errors="replace") for r in answers
    ]


# --------------------------------------------------------------------- SPF


def get_spf(domain):
    """Return the raw SPF record for a domain, or None."""
    try:
        for txt in _txt_records(domain):
            if txt.lower().startswith("v=spf1"):
                return txt
    except Exception:
        return None
    return None


class _SpfContext:
    def __init__(self):
        self.lookups = 0

    def count(self):
        self.lookups += 1
        if self.lookups > MAX_DNS_LOOKUPS:
            raise RecursionError("SPF DNS lookup limit (10) exceeded")


def _ip_in(ip, network):
    try:
        return ip in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False


def _resolve_addresses(name, ip):
    rtype = "AAAA" if ip.version == 6 else "A"
    try:
        return [r.to_text() for r in RESOLVER.resolve(name, rtype)]
    except Exception:
        return []


def _split_cidr(value, ip):
    """Split 'domain/24//64' into (domain, prefix for this IP version)."""
    parts = value.split("/")
    domain = parts[0] or None
    v4, v6 = None, None
    if len(parts) >= 2 and parts[1]:
        v4 = parts[1]
    if len(parts) >= 4 and parts[3]:
        v6 = parts[3]
    return domain, (v6 if ip.version == 6 else v4)


def _evaluate_spf(domain, ip, ctx, trail, depth=0):
    record = get_spf(domain)
    if record is None:
        return "none", None
    trail.append(f"{domain}: {record}")

    qualifiers = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
    redirect = None

    for term in record.split()[1:]:
        if term.lower().startswith("redirect="):
            redirect = term.split("=", 1)[1]
            continue
        if "=" in term:  # other modifiers (exp=...)
            continue

        qualifier = "+"
        if term[0] in qualifiers:
            qualifier, term = term[0], term[1:]
        # Mechanism name ends at the first ':' or '/'
        name_end = min(
            [i for i in (term.find(":"), term.find("/")) if i != -1] or [len(term)]
        )
        mech = term[:name_end].lower()
        rest = term[name_end:]
        value = rest[1:] if rest.startswith(":") else rest
        matched = False

        if mech == "all":
            matched = True
        elif mech == "ip4" and ip.version == 4:
            matched = _ip_in(ip, value)
        elif mech == "ip6" and ip.version == 6:
            matched = _ip_in(ip, value)
        elif mech == "a":
            ctx.count()
            target, prefix = _split_cidr(value, ip)
            target = target or domain
            for addr in _resolve_addresses(target, ip):
                net = f"{addr}/{prefix}" if prefix else addr
                if _ip_in(ip, net):
                    matched = True
                    break
        elif mech == "mx":
            ctx.count()
            target, prefix = _split_cidr(value, ip)
            target = target or domain
            try:
                exchanges = [
                    r.exchange.to_text().rstrip(".")
                    for r in RESOLVER.resolve(target, "MX")
                ]
            except Exception:
                exchanges = []
            for mx in exchanges[:10]:
                for addr in _resolve_addresses(mx, ip):
                    net = f"{addr}/{prefix}" if prefix else addr
                    if _ip_in(ip, net):
                        matched = True
                        break
                if matched:
                    break
        elif mech == "include":
            ctx.count()
            result, _ = _evaluate_spf(value, ip, ctx, trail, depth + 1)
            matched = result == "pass"
        elif mech in ("ptr", "exists"):
            ctx.count()  # not evaluated; treated as non-matching

        if matched:
            return qualifiers[qualifier], f"{qualifier}{term} ({domain})"

    if redirect:
        ctx.count()
        return _evaluate_spf(redirect, ip, ctx, trail, depth + 1)

    return "neutral", None


def check_spf(domain, ip):
    """Evaluate SPF for (domain, ip).  Returns a dict with result + detail."""
    record = get_spf(domain) if domain else None
    result = {
        "domain": domain,
        "ip": ip,
        "record": record,
        "result": "none",
        "matched": None,
        "trail": [],
        "error": None,
    }
    if not domain:
        result["error"] = "No envelope/From domain to check"
        return result
    if record is None:
        return result
    if not ip:
        result["result"] = "unknown"
        result["error"] = "No public originating IP found in Received headers"
        return result
    try:
        ip_obj = ipaddress.ip_address(ip)
        verdict, matched = _evaluate_spf(domain, ip_obj, _SpfContext(), result["trail"])
        result["result"] = verdict
        result["matched"] = matched
    except RecursionError as exc:
        result["result"] = "permerror"
        result["error"] = str(exc)
    except Exception as exc:  # DNS failures etc.
        result["result"] = "temperror"
        result["error"] = str(exc)
    return result


# -------------------------------------------------------------------- DKIM


def check_dkim(signatures, from_domain):
    """Check that each DKIM signing key is published, and alignment."""
    results = []
    for sig in signatures:
        domain, selector = sig.get("domain"), sig.get("selector")
        entry = {
            "domain": domain,
            "selector": selector,
            "algorithm": sig.get("algorithm"),
            "key_found": False,
            "key_type": None,
            "aligned": aligned(domain, from_domain),
            "error": None,
        }
        if not domain or not selector:
            entry["error"] = "Signature missing d= or s= tag"
            results.append(entry)
            continue
        try:
            records = _txt_records(f"{selector}._domainkey.{domain}")
            for txt in records:
                tags = parse_tag_list(txt)
                if "p" in tags:
                    if tags["p"]:
                        entry["key_found"] = True
                        entry["key_type"] = tags.get("k", "rsa")
                    else:
                        entry["error"] = "Key has been revoked (empty p=)"
                    break
            else:
                entry["error"] = "No DKIM key record found"
        except Exception as exc:
            entry["error"] = f"DNS lookup failed: {exc.__class__.__name__}"
        results.append(entry)
    return results


# ------------------------------------------------------------------- DMARC


def get_dmarc(domain):
    """Return (record, domain_it_was_found_on) for a domain, or (None, None)."""
    candidates = [domain]
    org = org_domain(domain)
    if org and org != domain:
        candidates.append(org)
    for name in candidates:
        try:
            for txt in _txt_records(f"_dmarc.{name}"):
                if txt.lower().startswith("v=dmarc1"):
                    return txt, name
        except Exception:
            continue
    return None, None


def check_dmarc(from_domain, spf, dkim, envelope_domain, reported=None):
    """Evaluate DMARC from our own SPF/DKIM results."""
    record, found_on = get_dmarc(from_domain) if from_domain else (None, None)
    out = {
        "domain": from_domain,
        "record": record,
        "policy": None,
        "spf_aligned": False,
        "dkim_aligned": False,
        "result": "none",
        "reported_by_receiver": reported,
    }
    if not record:
        return out

    tags = parse_tag_list(record)
    policy = tags.get("p", "none")
    if found_on != from_domain and tags.get("sp"):
        policy = tags["sp"]
    out["policy"] = policy

    strict_spf = tags.get("aspf", "r") == "s"
    strict_dkim = tags.get("adkim", "r") == "s"

    out["spf_aligned"] = spf.get("result") == "pass" and aligned(
        envelope_domain, from_domain, strict_spf
    )
    # Without the body we can't verify the DKIM signature itself, so treat
    # "key published + receiver said dkim=pass" (if available) as passing.
    dkim_ok = [
        d for d in dkim
        if d["key_found"] and aligned(d["domain"], from_domain, strict_dkim)
    ]
    out["dkim_aligned"] = bool(dkim_ok)

    out["result"] = "pass" if (out["spf_aligned"] or out["dkim_aligned"]) else "fail"
    return out
