import os
import re
import json
import base64
import hashlib
import ipaddress
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from urllib.parse import urlparse
from email import policy
from email.parser import BytesParser
from email.header import decode_header

# ================= KONFIGURASI =================
TARGET_FOLDER = "./sample_eml"
GSHEET_WEBHOOK_URL = "https://script.google.com/macros/s/PASTE_YOUR_WEB_APP_URL_HERE/exec"
LOCAL_BACKUP_JSON = "parsed_emails.json"
STATE_TRACKER_FILE = ".processed_eml_state.json"
# ===============================================

IP_REGEX = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\]')
URL_REGEX = re.compile(r'https?://[^\s<>"\'\)]+')
EMAIL_REGEX = re.compile(r'[\w\.-]+@[\w\.-]+\.\w+')
SUSPICIOUS_TLDS = {'.buzz', '.lol', '.top', '.xyz', '.click', '.tk', '.ml', '.ga', '.cf'}


def decode_mime_str(value):
    if not value:
        return ""
    decoded_parts = decode_header(str(value))
    result = []
    for part, charset in decoded_parts:
        if isinstance(part, bytes):
            result.append(part.decode(charset or 'utf-8', errors='replace'))
        else:
            result.append(part)
    return "".join(result)


def extract_domain(addr_str):
    match = EMAIL_REGEX.search(str(addr_str))
    return match.group(0).split('@')[-1].lower() if match else ""


def identify_provider(headers_dict, received_list, msg_id):
    raw_blob = " ".join([str(headers_dict), " ".join(received_list), str(msg_id)]).lower()
    fingerprints = [
        ("Google / Gmail", ["google.com", "1e100.net", "x-google-dkim"]),
        ("Google Groups (Abuse/Relay)", ["googlegroups.com"]),
        ("Microsoft 365 / Outlook", ["protection.outlook.com", "prod.outlook.com", "x-ms-exchange"]),
        ("Mailgun", ["mailgun.org", "mailgun.net", "x-mailgun"]),
        ("Customer.io", ["customer.io", "customeriomail.com"]),
        ("Amazon SES", ["amazonses.com", "x-ses-outgoing"]),
        ("SendGrid", ["sendgrid.net", "x-sg-eid"]),
        ("OVHcloud VPS / Self-Hosted", ["vps.ovh.net", "ovh.net"]),
    ]
    detected = [name for name, inds in fingerprints if any(ind in raw_blob for ind in inds)]
    return detected if detected else ["Unknown / Custom MTA"]


def try_decode_base64_url_params(url):
    decoded_findings = []
    parsed = urlparse(url)
    for target in [parsed.query, parsed.fragment.lstrip('?')]:
        if not target:
            continue
        for tok in re.findall(r'[A-Za-z0-9+/=]{12,}', target):
            try:
                padded = tok + '=' * (-len(tok) % 4)
                raw = base64.b64decode(padded).decode('utf-8')
                if any(c.isprintable() for c in raw) and len(raw) > 4:
                    decoded_findings.append(raw)
            except Exception:
                pass
    return decoded_findings


def parse_single_eml(file_path):
    raw_bytes = Path(file_path).read_bytes()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    all_headers = {}
    for k, v in msg.items():
        all_headers.setdefault(k, []).append(decode_mime_str(v))

    from_raw = decode_mime_str(msg.get('From', ''))
    return_path = decode_mime_str(msg.get('Return-Path', ''))
    subject = decode_mime_str(msg.get('Subject', ''))
    date_header = str(msg.get('Date', ''))
    msg_id = str(msg.get('Message-ID', ''))

    from_domain = extract_domain(from_raw)
    rp_domain = extract_domain(return_path)

    dkim_domains = []
    for dkim in all_headers.get('DKIM-Signature', []):
        m = re.search(r'\bd=([^;\s]+)', dkim)
        if m:
            dkim_domains.append(m.group(1).lower())

    # Rantai Received kronologis (bawah ke atas = asal ke tujuan)
    received_headers = all_headers.get('Received', [])
    extracted_ips = []
    for hop in reversed(received_headers):
        for ip_str in IP_REGEX.findall(hop):
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                extracted_ips.append({
                    "ip": ip_str,
                    "type": "private" if ip_obj.is_private else "public",
                    "hop": hop.strip()[:120]
                })
            except ValueError:
                pass

    public_ips = list(dict.fromkeys(x["ip"] for x in extracted_ips if x["type"] == "public"))
    origin_relay_ip = public_ips[0] if public_ips else ""

    plain_bodies, html_bodies, attachments = [], [], []
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            disp = str(part.get_content_disposition() or '')
            fname = part.get_filename()
            if fname or 'attachment' in disp:
                payload = part.get_payload(decode=True) or b''
                attachments.append({
                    "filename": decode_mime_str(fname),
                    "sha256": hashlib.sha256(payload).hexdigest()
                })
            elif ct == 'text/plain':
                plain_bodies.append(part.get_content())
            elif ct == 'text/html':
                html_bodies.append(part.get_content())
    else:
        if msg.get_content_type() == 'text/html':
            html_bodies.append(msg.get_content())
        else:
            plain_bodies.append(msg.get_content())

    full_text = "\n".join(plain_bodies)
    full_html = "\n".join(html_bodies)

    raw_urls = list(dict.fromkeys(URL_REGEX.findall(full_text + "\n" + full_html)))
    url_analysis = []
    for u in raw_urls:
        url_analysis.append({
            "url": u,
            "domain": urlparse(u).netloc.lower(),
            "decoded_params": try_decode_base64_url_params(u)
        })

    # Deteksi Pola & Anomali
    anomalies = []
    if from_domain and rp_domain and not rp_domain.endswith(from_domain):
        anomalies.append(f"Domain Mismatch: From ({from_domain}) != Return-Path ({rp_domain})")
    if not dkim_domains:
        anomalies.append("Missing DKIM Signature")
    if "@googlegroups.com" in msg_id.lower() and from_domain == "gmail.com":
        anomalies.append("Google Groups Relay Abuse Pattern")
    if "_smtpDate" in date_header or not date_header:
        anomalies.append(f"Malformed Date Header: {date_header}")
    if "</html>" in full_html.lower():
        trailing = full_html.lower().split("</html>")[-1].strip()
        if len(trailing) > 200:
            anomalies.append(f"Trailing Content After </html> ({len(trailing)} chars - Bayesian Poisoning)")
    for u_obj in url_analysis:
        if any(u_obj["domain"].endswith(tld) for tld in SUSPICIOUS_TLDS):
            anomalies.append(f"Suspicious TLD: {u_obj['domain']}")
        if u_obj["decoded_params"]:
            anomalies.append(f"Base64 URL Payload: {', '.join(u_obj['decoded_params'])}")

    providers = identify_provider(all_headers, received_headers, msg_id)

    return {
        "eml_sha256": file_sha256,
        "file_name": os.path.basename(file_path),
        "raw_headers": all_headers,
        "parsed": {
            "file_name": os.path.basename(file_path),
            "date": date_header,
            "subject": subject,
            "from_address": from_raw,
            "from_domain": from_domain,
            "return_path_domain": rp_domain,
            "dkim_domains": ", ".join(dkim_domains),
            "detected_providers": ", ".join(providers),
            "origin_relay_ip": origin_relay_ip,
            "all_public_ips": ", ".join(public_ips),
            "body_urls": "\n".join(u["url"] for u in url_analysis),
            "url_domains": ", ".join(dict.fromkeys(u["domain"] for u in url_analysis)),
            "decoded_base64_payloads": ", ".join(
                p for u in url_analysis for p in u["decoded_params"]
            ),
            "attachment_hashes": ", ".join(
                f"{a['filename']}:{a['sha256']}" for a in attachments
            ),
            "anomalies": " | ".join(anomalies),
            "anomaly_count": len(anomalies)
        },
        "providers_list": providers,
        "anomalies_list": anomalies
    }


def load_processed_hashes():
    if os.path.exists(STATE_TRACKER_FILE):
        with open(STATE_TRACKER_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def save_processed_hashes(hashes_set):
    with open(STATE_TRACKER_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(list(hashes_set)), f, indent=2)


def push_to_google_sheet(webhook_url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_pipeline():
    eml_files = list(Path(TARGET_FOLDER).glob("*.eml"))
    if not eml_files:
        print(f"[!] Tidak ada file .eml di {TARGET_FOLDER}")
        return

    processed_hashes = load_processed_hashes()
    new_items = []
    full_dump = []

    for fpath in eml_files:
        item = parse_single_eml(fpath)
        full_dump.append(item)
        if item["eml_sha256"] not in processed_hashes:
            new_items.append(item)

    # Simpan bongkaran mentah penuh ke JSON lokal
    with open(LOCAL_BACKUP_JSON, "w", encoding="utf-8") as f:
        json.dump(full_dump, f, indent=2, ensure_ascii=False)

    if not new_items:
        print("[*] Semua file .eml sudah pernah dikirim ke Google Sheets. Tidak ada data baru.")
        return

    # Bangun Pattern Clustering lintas email baru
    ip_clusters = defaultdict(list)
    provider_clusters = defaultdict(list)
    anomaly_clusters = defaultdict(list)

    for item in new_items:
        fname = item["file_name"]
        ip = item["parsed"]["origin_relay_ip"]
        if ip:
            ip_clusters[ip].append(fname)
        for prov in item["providers_list"]:
            provider_clusters[prov].append(fname)
        for anom in item["anomalies_list"]:
            anomaly_clusters[anom.split(":")[0]].append(fname)

    patterns_rows = []
    for ip, files in ip_clusters.items():
        patterns_rows.append({"category": "Origin_Relay_IP", "key": ip, "count": len(files), "files": ", ".join(files)})
    for prov, files in provider_clusters.items():
        patterns_rows.append({"category": "Email_Provider", "key": prov, "count": len(files), "files": ", ".join(files)})
    for anom, files in anomaly_clusters.items():
        patterns_rows.append({"category": "Anomaly_Pattern", "key": anom, "count": len(files), "files": ", ".join(files)})

    payload = {
        "scan_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "emails": [x["parsed"] for x in new_items],
        "patterns": patterns_rows
    }

    if "PASTE_YOUR_WEB_APP_URL_HERE" in GSHEET_WEBHOOK_URL:
        print("[!] Isi variabel GSHEET_WEBHOOK_URL terlebih dahulu untuk mengirim ke Google Sheets.")
        return

    res = push_to_google_sheet(GSHEET_WEBHOOK_URL, payload)
    if res.get("status") == "success":
        for item in new_items:
            processed_hashes.add(item["eml_sha256"])
        save_processed_hashes(processed_hashes)
        print(f"[+] Berhasil mengirim {res.get('rows_inserted')} email baru + {len(patterns_rows)} pattern ke Google Sheets.")


if __name__ == "__main__":
    run_pipeline()