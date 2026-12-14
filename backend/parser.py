"""Parse raw email headers into structured data.

Uses the stdlib ``email`` package so folded (multi-line) headers are
handled correctly, then extracts each ``Received:`` hop in chronological
order (oldest first, i.e. the order the message actually travelled).
"""

import ipaddress
import re
from email.parser import HeaderParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

IPV4_RE = r"(?:\d{1,3}\.){3}\d{1,3}"
IPV6_RE = r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
IP_IN_BRACKETS_RE = re.compile(
    rf"\[(?:IPv6:)?({IPV4_RE}|{IPV6_RE})\]", re.IGNORECASE
)
IP_ANYWHERE_RE = re.compile(rf"(?<![\d.])({IPV4_RE})(?![\d.])")
FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
WITH_RE = re.compile(r"\bwith\s+([^\s;()]+)", re.IGNORECASE)


def _unfold(value):
    return re.sub(r"\s+", " ", str(value)).strip() if value else None


def _valid_ip(candidate):
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def is_public_ip(ip):
    addr = _valid_ip(ip)
    return bool(addr and addr.is_global)


def domain_of(address):
    """Return the lower-cased domain part of an email address, or None."""
    if not address:
        return None
    _, addr = parseaddr(address)
    if "@" not in addr:
        return None
    return addr.rsplit("@", 1)[1].strip().strip(">").lower() or None


def parse_received(raw):
    """Parse a single Received header into its parts."""
    text = _unfold(raw)
    head, _, date_part = text.rpartition(";")
    if not head:
        head, date_part = text, ""

    from_match = FROM_RE.search(head)
    by_match = BY_RE.search(head)
    with_match = WITH_RE.search(head)

    # Only look for the sending IP in the "from" clause (before "by").
    from_clause = head
    if by_match:
        from_clause = head[: by_match.start()]

    ip = None
    for candidate in IP_IN_BRACKETS_RE.findall(from_clause):
        if _valid_ip(candidate):
            ip = candidate
            break
    if ip is None:
        for candidate in IP_ANYWHERE_RE.findall(from_clause):
            if _valid_ip(candidate):
                ip = candidate
                break

    timestamp = None
    if date_part.strip():
        try:
            timestamp = parsedate_to_datetime(date_part.strip())
        except (TypeError, ValueError, IndexError):
            timestamp = None

    return {
        "raw": text,
        "from_host": from_match.group(1) if from_match else None,
        "by_host": by_match.group(1) if by_match else None,
        "protocol": with_match.group(1) if with_match else None,
        "ip": ip,
        "public": is_public_ip(ip) if ip else False,
        "timestamp": timestamp.isoformat() if timestamp else None,
        "_dt": timestamp,
    }


def parse_headers(raw_headers):
    """Parse raw email headers and return a structured dict."""
    # Normalise line endings and drop any leading blank lines so the
    # stdlib parser sees the headers block.
    raw_headers = raw_headers.replace("\r\n", "\n").lstrip("\n")
    msg = HeaderParser().parsestr(raw_headers, headersonly=True)

    from_header = _unfold(msg.get("From"))
    return_path = _unfold(msg.get("Return-Path"))
    reply_to = _unfold(msg.get("Reply-To"))

    # Received headers are prepended by each server, so reverse them to
    # get oldest-first (origin -> destination).
    hops = [parse_received(r) for r in reversed(msg.get_all("Received", []))]

    previous = None
    for index, hop in enumerate(hops, start=1):
        hop["hop"] = index
        delay = None
        if previous and previous["_dt"] and hop["_dt"]:
            try:
                delay = (hop["_dt"] - previous["_dt"]).total_seconds()
            except TypeError:  # naive vs aware datetimes
                delay = None
        hop["delay_seconds"] = delay
        previous = hop
    for hop in hops:
        hop.pop("_dt", None)

    hop_ips = [h["ip"] for h in hops if h["ip"]]
    public_ips = []
    for ip in hop_ips:
        if is_public_ip(ip) and ip not in public_ips:
            public_ips.append(ip)

    # The earliest public IP in the chain is the best guess at where the
    # message really came from.
    origin_ip = public_ips[0] if public_ips else None

    dkim_signatures = []
    for sig in msg.get_all("DKIM-Signature", []):
        tags = parse_tag_list(_unfold(sig))
        dkim_signatures.append(
            {
                "domain": (tags.get("d") or "").lower() or None,
                "selector": tags.get("s"),
                "algorithm": tags.get("a"),
                "headers_signed": tags.get("h"),
            }
        )

    to_addresses = [addr for _, addr in getaddresses(msg.get_all("To", []))]

    return {
        "from": from_header,
        "from_display_name": parseaddr(from_header or "")[0] or None,
        "from_address": parseaddr(from_header or "")[1] or None,
        "domain": domain_of(from_header),
        "return_path": return_path,
        "return_path_domain": domain_of(return_path),
        "reply_to": reply_to,
        "reply_to_domain": domain_of(reply_to),
        "to": to_addresses,
        "subject": _unfold(msg.get("Subject")),
        "date": _unfold(msg.get("Date")),
        "message_id": _unfold(msg.get("Message-ID")),
        "authentication_results": [
            _unfold(v) for v in msg.get_all("Authentication-Results", [])
        ],
        "received_spf": _unfold(msg.get("Received-SPF")),
        "dkim_signatures": dkim_signatures,
        "received_hops": hops,
        "ips": public_ips,
        "origin_ip": origin_ip,
    }


def parse_tag_list(value):
    """Parse a DKIM/DMARC style 'k=v; k2=v2' tag list."""
    tags = {}
    if not value:
        return tags
    for part in value.split(";"):
        if "=" in part:
            key, _, val = part.partition("=")
            tags[key.strip().lower()] = re.sub(r"\s+", "", val)
    return tags


def parse_auth_results(values):
    """Extract spf/dkim/dmarc verdicts from Authentication-Results headers.

    Only the first (top-most, i.e. added by the receiving server) header
    is trusted, since anything below it could have been forged by the
    sender.
    """
    results = {"spf": None, "dkim": None, "dmarc": None}
    if not values:
        return results
    trusted = values[0]
    for method in results:
        match = re.search(rf"\b{method}\s*=\s*(\w+)", trusted, re.IGNORECASE)
        if match:
            results[method] = match.group(1).lower()
    return results
