import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

import requests

# No TG_TOKEN set = alerts are just printed on screen (for trying it out)
TOKEN = os.environ.get("TG_TOKEN")
CHATS = [c.strip() for c in os.environ.get("TG_CHAT", "").split(",") if c.strip()]

STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "match_state.json")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

CHECK_EVERY = 600  # seconds, when running as a loop on a server

# What you run. cpe = "vendor:product" names NVD uses, words = phrases to look for
# in a CVE description. Sample versions, put your real ones here.
PRODUCTS = [
    {"name": "nginx", "version": "1.24.0", "cpe": ["f5:nginx", "nginx:nginx"],
     "words": ["nginx"]},
    {"name": "PHP", "version": "8.2.10", "cpe": ["php:php"],
     "words": ["php versions", "php before", "php through", "php-src", "php-fpm"]},
    {"name": "Apache HTTP Server", "version": "2.4.57", "cpe": ["apache:http_server"],
     "words": ["apache http server", "apache httpd"]},
]


def vt(v):
    # "8.2.10" -> (8, 2, 10, 0, 0, 0)
    n = [int(x) for x in re.findall(r"\d+", v)]
    return tuple(n + [0] * (6 - len(n)))


def affects(m, cpe_version, mine):
    # is my version inside this NVD version range?
    mine = vt(mine)
    if cpe_version not in ("*", "-"):
        return vt(cpe_version) == mine
    if m.get("versionStartIncluding") and mine < vt(m["versionStartIncluding"]):
        return False
    if m.get("versionStartExcluding") and mine <= vt(m["versionStartExcluding"]):
        return False
    if m.get("versionEndIncluding") and mine > vt(m["versionEndIncluding"]):
        return False
    if m.get("versionEndExcluding") and mine >= vt(m["versionEndExcluding"]):
        return False
    return True


def description(cve):
    for d in cve.get("descriptions", []):
        if d["lang"] == "en":
            return d["value"]
    return ""


def severity(cve):
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        entries = cve.get("metrics", {}).get(key)
        if entries:
            e = next((x for x in entries if x.get("type") == "Primary"), entries[0])
            return f"{e['cvssData'].get('baseSeverity', '?')} ({e['cvssData']['baseScore']})"
    return "not scored yet"


def status(cve, p):
    # "affected" = NVD says my version is hit, "maybe" = mentioned but no version data yet,
    # "no" = not relevant
    found = False
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m["criteria"].lower().split(":")
                if not m.get("vulnerable") or len(parts) < 6:
                    continue
                if ":".join(parts[3:5]) not in p["cpe"]:
                    continue
                found = True
                if affects(m, parts[5], p["version"]):
                    return "affected"
    if found:
        return "no"
    text = description(cve).lower()
    if any(re.search(r"\b" + re.escape(w) + r"\b", text) for w in p["words"]):
        return "maybe"
    return "no"


def save(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)


def send(text):
    if not TOKEN or not CHATS:
        print(text + "\n")
        return True
    ok = False
    for chat in CHATS:
        try:
            r = requests.post(f"https://api.telegram.org/bot{TOKEN}/sendMessage",
                              data={"chat_id": chat, "text": text[:4000],
                                    "disable_web_page_preview": "true"}, timeout=15)
            if r.status_code == 200:
                ok = True
            else:
                print("telegram refused:", r.status_code, r.text)
        except requests.RequestException as e:
            print("telegram error:", e)
        time.sleep(1)
    return ok


def get_cves(start, end):
    # every CVE NVD published or changed in this window
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    cves, index = [], 0
    while True:
        params = {"lastModStartDate": start.strftime(fmt),
                  "lastModEndDate": end.strftime(fmt), "startIndex": index}
        r = requests.get(NVD_URL, params=params, timeout=60)
        r.raise_for_status()
        data = r.json()
        batch = [v["cve"] for v in data.get("vulnerabilities", [])]
        cves += batch
        index += len(batch)
        if not batch or index >= data.get("totalResults", 0):
            return cves
        time.sleep(6)  # NVD rate limit without an API key


def handle(cve, state):
    # alerts for one CVE, returns False if sending failed
    if cve.get("vulnStatus") == "Rejected":
        return True
    for p in PRODUCTS:
        st = status(cve, p)
        key = cve["id"] + "|" + p["name"]
        old = state["sent"].get(key)
        if st == "no" or old == st or old == "affected":
            continue  # alert once, and again only if "maybe" becomes "affected"
        note = ("AFFECTED - your version is in the affected range" if st == "affected"
                else "mentioned, versions not published yet - check manually")
        text = (f"{p['name']} {p['version']}: {note}\n"
                f"{cve['id']} | {severity(cve)}\n{description(cve)[:700]}\n"
                f"https://www.cve.org/CVERecord?id={cve['id']}")
        if not send(text):
            return False
        state["sent"][key] = st
        save(state)
    return True


def run_once():
    state = None
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            state = json.load(f)
    if state is None:
        state = {"last_run": None, "sent": {}, "kev": None}
        send("Vulnerability matcher is running.")

    now = datetime.now(timezone.utc)
    if state["last_run"]:
        start = datetime.fromisoformat(state["last_run"]) - timedelta(minutes=15)
    else:
        start = now - timedelta(days=3)  # first run: show the last 3 days as an example
    start = max(start, now - timedelta(days=100))

    # 1) NVD: new and updated CVEs
    try:
        cves = get_cves(start, now)
    except Exception as e:
        print("NVD failed:", e)
        cves = None
    if cves is not None:
        all_sent = True
        for cve in cves:
            try:
                if not handle(cve, state):
                    all_sent = False
                    break
            except Exception as e:
                print("skipped", cve.get("id"), ":", e)
        if all_sent:
            state["last_run"] = now.isoformat()

    # 2) CISA KEV: newly added exploited vulnerabilities
    try:
        kev = requests.get(KEV_URL, timeout=30).json()["vulnerabilities"]
    except Exception as e:
        print("KEV failed:", e)
        kev = None
    if kev is not None:
        if state["kev"] is None:
            state["kev"] = [e["cveID"] for e in kev]  # first run: just remember them
        else:
            for e in kev:
                if e["cveID"] in state["kev"]:
                    continue
                name = (e["vendorProject"] + " " + e["product"]).lower()
                failed = False
                for p in PRODUCTS:
                    if p["name"].lower() in name:
                        ok = send(f"[KEV - exploited in the wild] {p['name']} {p['version']}\n"
                                  f"{e['cveID']} | {e['vendorProject']} {e['product']}\n"
                                  f"KEV has no versions, check the vendor advisory\n"
                                  f"{e.get('shortDescription', '')}\n"
                                  f"https://www.cve.org/CVERecord?id={e['cveID']}")
                        failed = failed or not ok
                if failed:
                    break
                state["kev"].append(e["cveID"])

    save(state)
    print("done", flush=True)


if __name__ == "__main__":
    if os.environ.get("RUN_ONCE"):
        run_once()
    else:
        while True:
            try:
                run_once()
            except Exception as e:
                print("error:", e, flush=True)
            time.sleep(CHECK_EVERY)
