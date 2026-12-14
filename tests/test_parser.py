import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from parser import parse_auth_results, parse_headers, parse_received  # noqa: E402
from dns_checker import aligned, org_domain  # noqa: E402

SAMPLE = """Received: from mx.example.org (mx.example.org [93.184.215.14])
        by mail.example.org (Postfix) with ESMTPS id 4F1A2B3C4D;
        Mon, 7 Dec 2026 17:14:21 +0000
Received: from evil.example (host.evil.example [45.33.32.156])
        by mx.example.org (Postfix) with ESMTP id 9A8B7C6D5E;
        Mon, 7 Dec 2026 17:14:19 +0000
Received: from localhost (localhost [127.0.0.1])
        by evil.example (Postfix) with SMTP id 11223344;
        Mon, 7 Dec 2026 17:14:17 +0000
Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=bank.com; dkim=none; dmarc=fail
DKIM-Signature: v=1; a=rsa-sha256; d=Bank.com; s=sel1;
        h=from:to; bh=abc=; b=def=
Return-Path: <bounce@evil.example>
From: "Bank Support" <support@bank.com>
Reply-To: help@evil.example
Subject: Verify
  your account
"""


def test_basic_fields():
    r = parse_headers(SAMPLE)
    assert r["from_address"] == "support@bank.com"
    assert r["domain"] == "bank.com"
    assert r["return_path_domain"] == "evil.example"
    assert r["reply_to_domain"] == "evil.example"
    assert r["subject"] == "Verify your account"  # folded header unfolded


def test_hops_are_chronological_and_origin_is_first_public_ip():
    r = parse_headers(SAMPLE)
    hops = r["received_hops"]
    assert [h["ip"] for h in hops] == ["127.0.0.1", "45.33.32.156", "93.184.215.14"]
    assert hops[0]["public"] is False
    assert r["origin_ip"] == "45.33.32.156"
    assert r["ips"] == ["45.33.32.156", "93.184.215.14"]
    assert hops[1]["delay_seconds"] == 2


def test_dkim_signature_tags():
    sig = parse_headers(SAMPLE)["dkim_signatures"][0]
    assert sig["domain"] == "bank.com"
    assert sig["selector"] == "sel1"


def test_auth_results_uses_top_header():
    assert parse_auth_results(
        ["mx; spf=fail; dkim=none; dmarc=fail", "forged; spf=pass dkim=pass dmarc=pass"]
    ) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_received_ip_only_from_from_clause():
    hop = parse_received("from a.example ([10.0.0.1]) by b.example ([8.8.8.8]); Mon, 7 Dec 2026 10:00:00 +0000")
    assert hop["ip"] == "10.0.0.1"


def test_alignment():
    assert org_domain("mail.example.co.uk") == "example.co.uk"
    assert aligned("bounce.example.com", "example.com")
    assert not aligned("bounce.example.com", "example.com", strict=True)
    assert not aligned("evil.com", "example.com")
