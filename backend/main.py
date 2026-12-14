from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from dns_checker import check_dkim, check_dmarc, check_spf
from geo import get_ip_info_batch
from parser import parse_auth_results, parse_headers
from risk import calculate_risk

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_HEADER_BYTES = 200_000

app = FastAPI(title="Email Header Analyzer")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    headers: str


@app.get("/api/health")
def health():
    return {"message": "Email Header Analyzer API Running"}


@app.post("/analyze")
def analyze(data: AnalyzeRequest):
    raw = data.headers
    if not raw.strip():
        raise HTTPException(status_code=400, detail="No headers supplied")
    if len(raw) > MAX_HEADER_BYTES:
        raise HTTPException(status_code=413, detail="Headers too large")

    result = parse_headers(raw)

    # SPF is checked against the envelope sender (Return-Path) when present,
    # falling back to the From domain - that's what receiving servers do.
    envelope_domain = result["return_path_domain"] or result["domain"]
    result["spf"] = check_spf(envelope_domain, result["origin_ip"])
    result["dkim"] = check_dkim(result["dkim_signatures"], result["domain"])
    result["reported_auth"] = parse_auth_results(result["authentication_results"])
    result["dmarc"] = check_dmarc(
        result["domain"],
        result["spf"],
        result["dkim"],
        envelope_domain,
        reported=result["reported_auth"].get("dmarc"),
    )

    geo = get_ip_info_batch(result["ips"]) if result["ips"] else []
    geo_by_ip = {g.get("query"): g for g in geo}
    result["geo"] = geo
    for hop in result["received_hops"]:
        hop["geo"] = geo_by_ip.get(hop["ip"]) if hop["public"] else None
    result["origin"] = geo_by_ip.get(result["origin_ip"])

    result["risk"] = calculate_risk(result)
    return result


# Serve the frontend from the same server so one command runs everything.
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/", StaticFiles(directory=FRONTEND_DIR), name="frontend")
