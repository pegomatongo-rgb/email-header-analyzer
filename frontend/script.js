// When the page is served by the FastAPI backend, call it on the same
// origin; when opened directly from disk, fall back to the local server.
const API_BASE = location.protocol === "file:" ? "http://127.0.0.1:8000" : "";

let map = null;
let mapLayer = null;

const $ = (id) => document.getElementById(id);

// Header content is attacker-controlled: always escape before inserting.
function esc(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function setBadge(el, result) {
    const value = (result || "none").toLowerCase();
    el.textContent = value.toUpperCase();
    el.className = "badge " + ({
        pass: "good",
        fail: "bad",
        softfail: "warn",
        neutral: "warn",
        none: "warn",
        unknown: "warn",
        permerror: "bad",
        temperror: "warn",
    }[value] || "warn");
}

async function analyzeHeaders() {
    const headers = $("headers").value;
    const btn = $("analyze-btn");
    $("error").classList.add("hidden");

    if (!headers.trim()) {
        showError("Paste some email headers first.");
        return;
    }

    btn.disabled = true;
    btn.textContent = "Analyzing… (DNS + geolocation lookups)";

    try {
        const response = await fetch(`${API_BASE}/analyze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ headers }),
        });
        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.detail || `Server returned ${response.status}`);
        }
        render(data);
    } catch (error) {
        showError(
            error.message === "Failed to fetch"
                ? "Could not reach the backend. Is it running? (uvicorn main:app --reload in /backend)"
                : error.message
        );
    } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Threat";
    }
}

function showError(message) {
    $("error").textContent = message;
    $("error").classList.remove("hidden");
}

function render(data) {
    $("report").classList.remove("hidden");

    // ---- Summary cards
    const risk = data.risk || {};
    $("risk-score").textContent = risk.score ?? "--";
    $("verdict").textContent = risk.verdict ?? "--";
    const level = risk.score >= 60 ? "bad" : risk.score >= 30 ? "warn" : "good";
    $("verdict").className = "verdict " + level;
    $("risk-bar").style.width = `${risk.score || 0}%`;
    $("risk-bar").className = level;

    setBadge($("spf-status"), data.spf?.result);
    const dkim = data.dkim || [];
    const dkimResult = data.reported_auth?.dkim
        || (dkim.length === 0 ? "none"
            : dkim.some((d) => d.key_found && d.aligned) ? "pass" : "fail");
    setBadge($("dkim-status"), dkimResult);
    setBadge($("dmarc-status"), data.dmarc?.result);

    // ---- Claimed vs actual
    const origin = data.origin || {};
    const originLocation = origin.status === "success"
        ? [origin.city, origin.regionName, origin.country].filter(Boolean).join(", ")
        : null;
    const rows = [
        ["From (claimed)", data.from],
        ["From domain", data.domain],
        ["Return-Path", data.return_path],
        ["Reply-To", data.reply_to],
        ["Subject", data.subject],
        ["Origin IP (actual)", data.origin_ip || "not found"],
        ["Origin location", originLocation || "unknown"],
        ["Origin network", origin.as ? `${origin.as} — ${origin.isp || ""}` : "unknown"],
        ["First sending host", data.received_hops?.[0]?.from_host],
    ];
    $("identity").innerHTML = rows
        .filter(([, v]) => v)
        .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`)
        .join("");

    // ---- Reasons
    const reasons = risk.reasons || [];
    $("reasons").innerHTML = reasons.length
        ? reasons.map((r) => `<li><span class="pts">+${esc(r.points)}</span>${esc(r.reason)}</li>`).join("")
        : `<li class="ok">No red flags found.</li>`;

    // ---- Hops table
    const hops = data.received_hops || [];
    $("hops").innerHTML = hops.length
        ? hops.map((h) => {
            const g = h.geo && h.geo.status === "success" ? h.geo : null;
            const loc = g ? `${g.city || ""}${g.city ? ", " : ""}${g.countryCode || ""}` : (h.ip ? (h.public ? "lookup failed" : "private / internal") : "—");
            const asn = g ? `${g.as || ""}${g.hosting ? " · hosting" : ""}${g.proxy ? " · proxy" : ""}` : "—";
            const delay = h.delay_seconds == null ? "—" : formatDelay(h.delay_seconds);
            return `<tr class="${g ? "" : "dim"}">
                <td>${h.hop}</td>
                <td>${esc(h.from_host || "—")}</td>
                <td>${esc(h.by_host || "—")}</td>
                <td class="mono">${esc(h.ip || "—")}</td>
                <td>${esc(loc)}</td>
                <td>${esc(asn)}</td>
                <td class="${h.delay_seconds > 300 || h.delay_seconds < 0 ? "warn-text" : ""}">${esc(delay)}</td>
            </tr>`;
        }).join("")
        : `<tr><td colspan="7">No Received headers found.</td></tr>`;

    // ---- Auth details
    $("auth-details").innerHTML = renderAuth(data);

    // ---- Map
    renderMap(hops);

    $("results").textContent = JSON.stringify(data, null, 2);
    $("report").scrollIntoView({ behavior: "smooth" });
}

function formatDelay(seconds) {
    if (seconds < 0) return `${seconds}s (clock skew?)`;
    if (seconds < 60) return `${Math.round(seconds)}s`;
    if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
    return `${(seconds / 3600).toFixed(1)}h`;
}

function renderAuth(data) {
    const spf = data.spf || {};
    const dmarc = data.dmarc || {};
    const reported = data.reported_auth || {};
    const dkimRows = (data.dkim || []).map((d) => `
        <li>d=<b>${esc(d.domain)}</b> s=<b>${esc(d.selector)}</b> —
            key ${d.key_found ? "found ✔" : "NOT found ✘"},
            ${d.aligned ? "aligned with From ✔" : "not aligned with From ✘"}
            ${d.error ? `<span class="muted">(${esc(d.error)})</span>` : ""}</li>`).join("");

    return `
    <div>
        <h3>SPF <span class="badge ${badgeClass(spf.result)}">${esc((spf.result || "none").toUpperCase())}</span></h3>
        <p>Checked whether <b>${esc(spf.ip || "?")}</b> may send for <b>${esc(spf.domain || "?")}</b>.</p>
        <p class="mono small">${esc(spf.record || "No SPF record")}</p>
        ${spf.matched ? `<p>Matched mechanism: <code>${esc(spf.matched)}</code></p>` : ""}
        ${spf.error ? `<p class="muted">${esc(spf.error)}</p>` : ""}
        ${spf.trail?.length > 1 ? `<details><summary>Lookup trail (${spf.trail.length} records)</summary><pre class="small">${esc(spf.trail.join("\n"))}</pre></details>` : ""}
    </div>
    <div>
        <h3>DKIM</h3>
        ${dkimRows ? `<ul>${dkimRows}</ul>` : "<p>No DKIM-Signature header present.</p>"}
        <p class="muted small">Headers alone can't prove the signature (the body hash needs the full message), so we verify the public key is published and the signing domain aligns.</p>
    </div>
    <div>
        <h3>DMARC <span class="badge ${badgeClass(dmarc.result)}">${esc((dmarc.result || "none").toUpperCase())}</span></h3>
        <p class="mono small">${esc(dmarc.record || "No DMARC record")}</p>
        <p>Policy: <b>${esc(dmarc.policy || "—")}</b> · SPF aligned: ${dmarc.spf_aligned ? "✔" : "✘"} · DKIM aligned: ${dmarc.dkim_aligned ? "✔" : "✘"}</p>
    </div>
    <div>
        <h3>Receiver's verdict</h3>
        <p class="muted small">From the top Authentication-Results header (added by the receiving server).</p>
        <p>spf=<b>${esc(reported.spf || "—")}</b> · dkim=<b>${esc(reported.dkim || "—")}</b> · dmarc=<b>${esc(reported.dmarc || "—")}</b></p>
    </div>`;
}

function badgeClass(result) {
    return { pass: "good", fail: "bad", permerror: "bad" }[result] || "warn";
}

function renderMap(hops) {
    if (!map) {
        map = L.map("map", { worldCopyJump: true }).setView([20, 0], 2);
        L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
            maxZoom: 18,
            className: "dark-tiles",
        }).addTo(map);
    }
    if (mapLayer) mapLayer.remove();
    mapLayer = L.layerGroup().addTo(map);

    const points = [];
    hops.forEach((h) => {
        const g = h.geo;
        if (!g || g.status !== "success") return;
        const latlng = [g.lat, g.lon];
        const isOrigin = points.length === 0;
        points.push(latlng);
        const icon = L.divIcon({
            className: "",
            html: `<div class="hop-marker ${isOrigin ? "origin" : ""}">${h.hop}</div>`,
            iconSize: [28, 28],
            iconAnchor: [14, 14],
        });
        L.marker(latlng, { icon })
            .bindPopup(`<b>Hop ${h.hop}${isOrigin ? " (origin)" : ""}</b><br>
                ${esc(h.ip)}<br>${esc(h.from_host || "")}<br>
                ${esc([g.city, g.country].filter(Boolean).join(", "))}<br>
                ${esc(g.as || "")}<br>${esc(g.isp || "")}`)
            .addTo(mapLayer);
    });

    if (points.length > 1) {
        L.polyline(points, { color: "#00C2FF", weight: 2, dashArray: "6 6" }).addTo(mapLayer);
    }
    // The map container may have just become visible.
    setTimeout(() => {
        map.invalidateSize();
        if (points.length) map.fitBounds(points, { padding: [40, 40], maxZoom: 6 });
    }, 50);
}

$("analyze-btn").addEventListener("click", analyzeHeaders);
document.querySelectorAll("[data-sample]").forEach((btn) =>
    btn.addEventListener("click", () => {
        $("headers").value = SAMPLES[btn.dataset.sample];
    })
);
