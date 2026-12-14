"""Turn the analysis into a 0-100 risk score with human-readable reasons."""

from dns_checker import aligned


def calculate_risk(result):
    score = 0
    reasons = []

    def flag(points, reason):
        nonlocal score
        score += points
        reasons.append({"points": points, "reason": reason})

    spf = result.get("spf") or {}
    dkim = result.get("dkim") or []
    dmarc = result.get("dmarc") or {}
    reported = result.get("reported_auth") or {}
    from_domain = result.get("domain")

    # --- Authentication -------------------------------------------------
    spf_result = spf.get("result")
    if spf_result == "fail":
        flag(30, f"SPF hard fail: {spf.get('ip')} is not allowed to send for {spf.get('domain')}")
    elif spf_result == "softfail":
        flag(20, f"SPF softfail: {spf.get('ip')} is not authorised by {spf.get('domain')} (~all)")
    elif spf_result == "none":
        flag(15, f"No SPF record published for {spf.get('domain') or 'sender domain'}")
    elif spf_result in ("permerror", "temperror"):
        flag(10, f"SPF could not be evaluated ({spf.get('error')})")

    if not dkim:
        flag(15, "Message has no DKIM signature")
    elif not any(d["key_found"] for d in dkim):
        if any("revoked" in (d.get("error") or "") for d in dkim) and reported.get("dkim") == "pass":
            flag(5, "DKIM key has since been rotated/revoked (normal for older mail; receiver reported dkim=pass)")
        else:
            flag(20, "DKIM signing key not found in DNS")
    elif not any(d["aligned"] and d["key_found"] for d in dkim):
        flag(15, "DKIM signature domain does not align with the From domain")

    dmarc_result = dmarc.get("result")
    if dmarc_result == "none":
        flag(15, f"No DMARC record for {from_domain}")
    elif dmarc_result == "fail":
        points = 30 if dmarc.get("policy") in ("reject", "quarantine") else 20
        flag(points, f"DMARC fails (policy p={dmarc.get('policy')})")

    for method in ("spf", "dkim", "dmarc"):
        verdict = reported.get(method)
        if verdict in ("fail", "softfail", "permerror"):
            flag(10, f"Receiving server reported {method}={verdict}")

    # --- Spoofing indicators ---------------------------------------------
    rp_domain = result.get("return_path_domain")
    if rp_domain and from_domain and not aligned(rp_domain, from_domain):
        flag(10, f"Return-Path domain ({rp_domain}) differs from From domain ({from_domain})")

    reply_domain = result.get("reply_to_domain")
    if reply_domain and from_domain and not aligned(reply_domain, from_domain):
        flag(15, f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}) - replies go elsewhere")

    display = (result.get("from_display_name") or "").lower()
    if from_domain and "@" in display and from_domain not in display:
        flag(15, "Display name contains a different email address (display-name spoofing)")

    # Big mail providers (Google, Microsoft...) are often tagged as hosting
    # or proxy by geo-IP databases, so only count these when the IP is not
    # an SPF-authorised sender.
    origin = result.get("origin") if spf_result != "pass" else None
    if origin and origin.get("hosting"):
        flag(5, f"Originating IP {origin.get('query')} belongs to a hosting/cloud provider ({origin.get('isp')})")
    if origin and origin.get("proxy"):
        flag(10, f"Originating IP {origin.get('query')} is flagged as a proxy/VPN")

    if not result.get("ips"):
        flag(10, "No public originating IP found in Received headers")

    if not result.get("received_hops"):
        flag(10, "No Received headers - this doesn't look like a complete header set")

    score = min(score, 100)
    if score >= 60:
        verdict = "Likely Phishing"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Low Risk"

    return {"score": score, "verdict": verdict, "reasons": reasons}
