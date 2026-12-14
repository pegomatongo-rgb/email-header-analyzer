"""IP geolocation + ASN lookup via ip-api.com (free tier, no key)."""

import requests

BATCH_URL = "http://ip-api.com/batch"
FIELDS = "status,message,query,country,countryCode,regionName,city,lat,lon,isp,org,as,asname,hosting,proxy"

_cache = {}


def get_ip_info(ip):
    """Look up a single IP."""
    return get_ip_info_batch([ip])[0]


def get_ip_info_batch(ips):
    """Look up many IPs in one request (max 100 per ip-api batch call)."""
    missing = [ip for ip in dict.fromkeys(ips) if ip not in _cache]
    if missing:
        try:
            response = requests.post(
                BATCH_URL,
                params={"fields": FIELDS},
                json=missing[:100],
                timeout=8,
            )
            response.raise_for_status()
            for item in response.json():
                _cache[item.get("query")] = item
        except Exception as exc:
            for ip in missing:
                _cache.setdefault(
                    ip, {"query": ip, "status": "fail", "message": f"lookup failed: {exc.__class__.__name__}"}
                )
    return [_cache.get(ip, {"query": ip, "status": "fail"}) for ip in ips]
