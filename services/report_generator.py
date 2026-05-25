"""
Automated Incident Report Generator
Produces a full HTML incident report from an Incident + correlated alerts + intel.
"""
import json
from datetime import datetime

REPORT_CSS = """
body{font-family:'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:2rem}
h1{color:#00d4ff;border-bottom:2px solid #00d4ff;padding-bottom:.5rem}
h2{color:#58a6ff;margin-top:2rem}
table{width:100%;border-collapse:collapse;margin:1rem 0}
th{background:#161b22;color:#00d4ff;padding:.6rem 1rem;text-align:left}
td{padding:.5rem 1rem;border-bottom:1px solid #21262d}
.badge{display:inline-block;padding:.2rem .6rem;border-radius:4px;font-size:.8rem;font-weight:bold}
.CRITICAL{background:#7f1d1d;color:#fca5a5}.HIGH{background:#78350f;color:#fcd34d}
.MEDIUM{background:#1e3a5f;color:#93c5fd}.LOW{background:#14532d;color:#86efac}
.INFO{background:#1f2937;color:#9ca3af}
.timeline-item{border-left:3px solid #00d4ff;padding-left:1rem;margin:.8rem 0}
.timeline-time{color:#8b949e;font-size:.85rem}
.exec-box{background:#0f2744;border-left:4px solid #00d4ff;padding:1rem 1.5rem;border-radius:0 6px 6px 0;margin:1rem 0}
.rem-item{background:#0d2b1e;border-left:4px solid #3fb950;padding:.8rem 1rem;margin:.4rem 0;border-radius:0 4px 4px 0}
footer{margin-top:3rem;color:#8b949e;font-size:.8rem;border-top:1px solid #21262d;padding-top:1rem}
"""

REMEDIATION_MAP = {
    "brute_force": ["Implement account lockout after 5 failed attempts.","Enforce MFA on all services.","Block source IP at perimeter firewall.","Deploy fail2ban or rate-limiting."],
    "phishing": ["Quarantine malicious emails.","Block sender domain at email gateway.","Reset credentials for affected users.","Enable DMARC, DKIM, SPF."],
    "malware": ["Isolate affected host immediately.","Run full EDR scan and collect memory dump.","Remove all persistence mechanisms.","Reset all credentials on affected host."],
    "ransomware": ["ISOLATE all affected systems immediately.","Notify IR team and legal/compliance.","Check for public decryptors.","Restore from clean backups."],
    "data_exfil": ["Block outbound connections to exfil endpoints.","Classify data potentially exfiltrated.","Notify DPO and assess breach obligations.","Revoke compromised API keys."],
    "recon": ["Block scanning source IPs.","Reduce attack surface — close unnecessary ports.","Patch all running services.","Enable port-scan detection on IDS/IPS."],
    "lateral_movement": ["Reset all domain credentials.","Restrict SMB lateral movement.","Limit admin rights (least privilege).","Deploy network segmentation."],
    "dos": ["Enable rate limiting at perimeter.","Contact upstream ISP/CDN for traffic filtering.","Implement ACLs for offending subnets."],
    "web_attack": ["Patch exploited vulnerability immediately.","Deploy WAF rules.","Review logs for successful exploitation.","Rotate all application credentials."],
    "unknown": ["Investigate alert context thoroughly.","Collect logs for forensic analysis.","Consult threat intel feeds."],
}


def generate_report(incident, alerts: list, intel_data: list = None) -> str:
    now = datetime.utcnow()
    severity = incident.severity
    category = incident.category or "unknown"
    affected = json.loads(incident.affected_assets) if incident.affected_assets else []
    remediation = REMEDIATION_MAP.get(category, REMEDIATION_MAP["unknown"])

    timeline_html = ""
    for alert in sorted(alerts, key=lambda a: a.timestamp):
        timeline_html += f"""<div class="timeline-item">
            <div class="timeline-time">{alert.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}</div>
            <div><span class="badge {alert.severity}">{alert.severity}</span> [{alert.category}] {alert.raw_text[:200]}</div>
        </div>"""

    all_iocs = set()
    for alert in alerts:
        iocs = json.loads(alert.ioc_values) if alert.ioc_values else []
        all_iocs.update(iocs)
        if alert.source_ip:
            all_iocs.add(alert.source_ip)

    ioc_rows = "".join(
        f"<tr><td><code>{ioc}</code></td><td>{'IP' if '.' in ioc and ioc[0].isdigit() else 'Domain/Hash'}</td></tr>"
        for ioc in list(all_iocs)[:20]
    )

    intel_html = "<p><em>No enrichment data available.</em></p>"
    if intel_data:
        rows = "".join(
            f"<tr><td><code>{i.get('ioc_value','—')}</code></td><td>{i.get('composite_score',0):.1f}</td>"
            f"<td>{i.get('abuseipdb',{}).get('abuse_score',0)}%</td>"
            f"<td>{i.get('virustotal',{}).get('malicious',0)}/{i.get('virustotal',{}).get('total',72)}</td>"
            f"<td>{i.get('otx',{}).get('pulse_count',0)}</td><td>{i.get('country','—')}</td></tr>"
            for i in intel_data
        )
        intel_html = f"<table><tr><th>IOC</th><th>Score</th><th>AbuseIPDB</th><th>VT</th><th>OTX</th><th>Country</th></tr>{rows}</table>"

    rem_html = "".join(f'<div class="rem-item">✅ {r}</div>' for r in remediation)
    assets_html = ", ".join(f"<code>{a}</code>" for a in affected) or "<em>Not identified</em>"
    alert_rows = "".join(
        f"<tr><td>{i+1}</td><td>{a.timestamp.strftime('%H:%M:%S')}</td>"
        f"<td><span class='badge {a.severity}'>{a.severity}</span></td>"
        f"<td>{a.category}</td><td>{a.source_ip or '—'}</td><td>{a.raw_text[:100]}</td></tr>"
        for i, a in enumerate(alerts)
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>SOC Incident Report — INC-{incident.id:04d}</title>
<style>{REPORT_CSS}</style></head><body>
<h1>🛡️ SOC Incident Report</h1>
<p><strong>Incident ID:</strong> INC-{incident.id:04d} &nbsp;|&nbsp;
<strong>Generated:</strong> {now.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp;
<strong>Severity:</strong> <span class="badge {severity}">{severity}</span></p>

<div class="exec-box"><h2 style="margin-top:0">📋 Executive Summary</h2>
<p><strong>{incident.title}</strong></p>
<p>{incident.description or 'Automated correlation detected a suspicious activity pattern.'}</p>
<ul>
<li><strong>Category:</strong> {category.replace('_',' ').title()}</li>
<li><strong>Alert Count:</strong> {len(alerts)}</li>
<li><strong>Severity Score:</strong> {incident.severity_score:.1f}/100</li>
<li><strong>Status:</strong> {incident.status.upper()}</li>
<li><strong>Detection Time:</strong> {incident.created_at.strftime('%Y-%m-%d %H:%M UTC')}</li>
<li><strong>Affected Assets:</strong> {assets_html}</li>
</ul></div>

<h2>⏱️ Alert Timeline</h2>
{timeline_html or '<p><em>No timeline data.</em></p>'}

<h2>🔍 Indicators of Compromise</h2>
<table><tr><th>IOC Value</th><th>Type</th></tr>
{ioc_rows or '<tr><td colspan="2"><em>No IOCs extracted</em></td></tr>'}</table>

<h2>🌐 Threat Intelligence Enrichment</h2>{intel_html}

<h2>🏥 Remediation Recommendations</h2>{rem_html}

<h2>📎 Raw Alert Data</h2>
<table><tr><th>#</th><th>Time</th><th>Severity</th><th>Category</th><th>Source IP</th><th>Summary</th></tr>
{alert_rows}</table>

<footer><p>Generated by AI-Augmented SOC Automation Engine — {now.strftime('%Y-%m-%d %H:%M UTC')}</p>
<p>This report is auto-generated. Analyst review recommended before distribution.</p></footer>
</body></html>"""
