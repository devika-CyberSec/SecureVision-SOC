"""Mini SOC engine v3: SQLite + threat intel (local IOC list, ThreatFox, VirusTotal) + dashboard.
Run:  sudo ./venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000
Optional API keys go in soc.env next to this file (one per line):  ABUSECH_KEY=...   VT_KEY=...
"""
import json, os, re, time, queue, threading, sqlite3, ipaddress, urllib.request, urllib.error, csv, io
from collections import deque, defaultdict, Counter
from contextlib import asynccontextmanager
from datetime import datetime
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env():
    p = os.path.join(HERE, "soc.env")
    if os.path.exists(p):
        for l in open(p):
            l = l.strip()
            if l and not l.startswith("#") and "=" in l:
                k, v = l.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


load_env()
ABUSECH_KEY = os.getenv("ABUSECH_KEY", "")
VT_KEY = os.getenv("VT_KEY", "")
DB_PATH = os.getenv("SOC_DB", os.path.join(HERE, "soc.db"))
WAZUH_ALERTS = os.getenv("WAZUH_ALERTS", "/var/ossec/logs/alerts/alerts.json")
SURICATA_EVE = os.getenv("SURICATA_EVE", "/var/log/suricata/eve.json")
ZEEK_CONN_LOG = "/var/log/zeek-forwarded/conn.log"
WAZUH_ARCHIVES = "/var/ossec/logs/archives/archives.json"
LOCAL_FILE = os.path.join(HERE, "ioc_list.txt")
RETENTION_DAYS, BACKFILL_LINES = 7, 3000

LOCK = threading.Lock()
recent_scans = {}
fails = defaultdict(deque)
zports = defaultdict(deque)
TIQ = queue.Queue(maxsize=500)
sensors = defaultdict(dict)          # src_ip -> {sensor: last time it raised a notable alert}
host_drops = {}                      # host -> time of last suspicious file drop
fp = defaultdict(deque)              # (source, host, desc) -> timestamps (noise detection)
SUP, SUP_HITS, TUNED, SUP_LAST, HIDDEN = [], Counter(), Counter(), {}, Counter()
TI_STATS = {n: dict(lookups=0, matches=0, errors=0, last_error="", last_ok=None, last_error_t=None) for n in ("ThreatFox", "VirusTotal")}
TI_LOG = deque(maxlen=100)
TI_CALLS = defaultdict(deque)
TRUSTED_WRITERS = {"msmpeng.exe", "mpcmdrun.exe", "trustedinstaller.exe", "tiworker.exe", "msiexec.exe",
                   "microsoftedgeupdate.exe", "wuauclt.exe", "musnotification.exe", "setuphost.exe",
                   "sihclient.exe", "dllhost.exe", "svchost.exe"}
TRUSTED_PATHS = ("c:\\windows\\softwaredistribution\\", "c:\\windows\\winsxs\\",
                 "c:\\windows\\servicing\\", "c:\\programdata\\microsoft\\windows defender\\")
BUILTIN_WRITERS, CUSTOM_WRITERS = set(TRUSTED_WRITERS), set()
FAIL_WORDS = ("failed password", "authentication fail", "non-existent user", "login failed", "invalid user")
DROP_WORDS = ("dropped", "scripting file created")
EXEC_WORDS = ("command prompt", "powershell", "abnormal process", "wscript", "cscript", "mshta", "rundll32", "regsvr32")


# ---------- Database ----------
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL")
db.execute("PRAGMA synchronous=NORMAL")
if db.execute("PRAGMA user_version").fetchone()[0] < 5:      # older schema: rebuild (logs are re-read)
    db.execute("DROP TABLE IF EXISTS events")
    db.execute("DROP TABLE IF EXISTS offsets")
    db.execute("PRAGMA user_version=5")
db.execute("""CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, t REAL, ts TEXT, seen TEXT, source TEXT, host TEXT,
    src_ip TEXT, dest_ip TEXT, msg TEXT, score INTEGER, severity TEXT, correlated INTEGER,
    mitre TEXT, reasons TEXT, extra TEXT, ti TEXT, parts TEXT)""")
db.execute("CREATE INDEX IF NOT EXISTS idx_t ON events(t)")
db.execute("CREATE TABLE IF NOT EXISTS offsets(path TEXT PRIMARY KEY, pos INTEGER)")
db.execute("CREATE TABLE IF NOT EXISTS ti_cache(key TEXT PRIMARY KEY, result TEXT, checked REAL)")
db.execute("CREATE TABLE IF NOT EXISTS suppress(id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, host TEXT, msg TEXT, process TEXT, created REAL)")
db.execute("CREATE TABLE IF NOT EXISTS case_status(fp TEXT PRIMARY KEY, status TEXT, note TEXT, updated REAL)")
db.execute("CREATE TABLE IF NOT EXISTS case_notes(id INTEGER PRIMARY KEY AUTOINCREMENT, fp TEXT, t REAL, status TEXT, note TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS trusted_writers(name TEXT PRIMARY KEY)")
for _col in ("enabled INTEGER DEFAULT 1", "expires REAL", "hits INTEGER DEFAULT 0", "last_hit REAL", "removed INTEGER DEFAULT 0"):
    try:
        db.execute("ALTER TABLE suppress ADD COLUMN " + _col)
    except sqlite3.OperationalError:
        pass
db.execute("DELETE FROM events WHERE t < ?", (time.time() - RETENTION_DAYS * 86400,))
db.commit()
if not os.path.exists(LOCAL_FILE):
    open(LOCAL_FILE, "w").write("# Your own blocklist: one IP, domain or SHA256 per line.\n"
                                "# Example (remove the #):\n# 10.10.10.5   # Kali attacker VM\n")


def sev(score):
    return "high" if score >= 70 else "medium" if score >= 40 else "low"


def event_time(ts):
    try:
        return float(ts) if isinstance(ts, (int, float)) else datetime.fromisoformat(str(ts)).timestamp()
    except Exception:
        return time.time()


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except Exception:
        return False


def save_event(e):
    cur = db.execute("""INSERT INTO events(t,ts,seen,source,host,src_ip,dest_ip,msg,score,severity,
        correlated,mitre,reasons,extra,ti,parts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'[]',?)""",
                     (e["t"], e["ts"], e["seen"], e["source"], e["host"], e["src_ip"], e["dest_ip"],
                      e["desc"], e["score"], e["severity"], int(e["correlated"]),
                      json.dumps(e["mitre"]), json.dumps(e["reasons"]), json.dumps(e["extra"]),
                      json.dumps(e["parts"])))
    db.commit()
    return cur.lastrowid


# ---------- 1. Normalization ----------
def normalize(source, raw):
    if source == "wazuh":
        r = raw.get("rule", {})
        lvl = int(r.get("level", 0))
        if lvl < 3 or "suricata" in r.get("groups", []):
            return None
        ag, data = raw.get("agent", {}), raw.get("data", {})
        w = data.get("win", {}).get("eventdata", {})
        h = re.search(r"SHA256=([A-Fa-f0-9]{64})", w.get("hashes", "") or "")
        sip = data.get("srcip") or w.get("ipAddress")
        if sip in ("-", "::1", "127.0.0.1", ""):
            sip = None
        extra = {k: v for k, v in dict(process=w.get("image"), file=w.get("targetFilename"),
                 cmd=(w.get("commandLine") or "")[:300], parent=w.get("parentImage"),
                 user=w.get("user") or data.get("dstuser") or data.get("srcuser"),
                 dst_ip=w.get("destinationIp"), sha256=h.group(1).lower() if h else None).items() if v}
        return dict(ts=raw.get("timestamp"), source="wazuh", host=ag.get("name", "manager"),
                    src_ip=sip, dest_ip=ag.get("ip"), desc=r.get("description", ""),
                    groups=r.get("groups", []), base=min(lvl * 5, 75),
                    mitre=list(r.get("mitre", {}).get("id", [])), extra=extra)
    if source == "suricata":
        if raw.get("event_type") == "flow":
            flow = raw.get("flow") or {}
            tcp = raw.get("tcp") or {}
            if not raw.get("src_ip") or not raw.get("dest_ip"):
                return None
            proto = raw.get("proto", "?")
            port = raw.get("dest_port")
            state = tcp.get("state") or flow.get("state", "unknown")
            return dict(
                ts=raw.get("timestamp"), source="suricata",
                host=raw.get("dest_ip"), src_ip=raw.get("src_ip"),
                dest_ip=raw.get("dest_ip"),
                desc=f"SURICATA FLOW {proto} connection to port {port} ({state})",
                groups=[], base=5, mitre=[],
                extra={
                    "observation": True,
                    "proto": proto,
                    "port": port,
                    "flow_state": flow.get("state"),
                    "tcp_state": tcp.get("state"),
                    "flow_reason": flow.get("reason")
                }
            )
        if raw.get("event_type") != "alert":
            return None
        a = raw.get("alert", {})
        sig = a.get("signature", "")
        base = {1: 70, 2: 45, 3: 25}.get(a.get("severity", 3), 25)
        if sig.startswith("ET INFO"):
            base = min(base, 15)
        return dict(ts=raw.get("timestamp"), source="suricata", host=raw.get("dest_ip"),
                    src_ip=raw.get("src_ip"), dest_ip=raw.get("dest_ip"), desc=sig, groups=[],
                    base=base, mitre=["T1046"] if "scan" in sig.lower() else [],
                    extra={"category": a.get("category"), "proto": raw.get("proto")})
    if source == "zeek":
        raw = {k.replace("id_orig_h", "id.orig_h").replace("id_resp_h", "id.resp_h")
                .replace("id_resp_p", "id.resp_p"): v for k, v in raw.items()}
        if "id.orig_h" not in raw:
            return None
        try:
            for ip in (raw["id.orig_h"], raw["id.resp_h"]):
                a = ipaddress.ip_address(ip)
                if a.is_multicast or a.is_link_local or a.is_unspecified or ip == "255.255.255.255":
                    return None          # skip noise: multicast, link-local, broadcast
        except ValueError:
            return None
        ts = datetime.fromtimestamp(float(raw.get("ts", time.time()))).isoformat()
        return dict(ts=ts, source="zeek", host=raw["id.resp_h"], src_ip=raw["id.orig_h"],
                    dest_ip=raw["id.resp_h"], groups=[], base=5, mitre=[], port=raw.get("id.resp_p"),
                    desc=f"{raw.get('proto','?')} conn to port {raw.get('id.resp_p')} state {raw.get('conn_state','')}",
                    extra={"port": raw.get("id.resp_p"), "service": raw.get("service")})
    return None


# ---------- 2. Tuning, correlation and risk scoring ----------
def is_fail_text(d, groups):
    return any(g in ("authentication_failed", "authentication_failures", "invalid_login") for g in groups) \
        or any(w in d for w in FAIL_WORDS)


def is_success_text(d, groups):
    return "authentication_success" in groups or "authentication success" in d or "accepted password" in d \
        or "accepted publickey" in d


def recent(dq, now, window):
    while dq and now - dq[0] > window:
        dq.popleft()
    return len(dq)


def load_suppress():
    with LOCK:
        rows = db.execute("SELECT id,source,host,msg,process,created FROM suppress "
                          "WHERE COALESCE(enabled,1)=1 AND (expires IS NULL OR expires>?)", (time.time(),)).fetchall()
    SUP[:] = [dict(r) for r in rows]


def load_trusted():
    with LOCK:
        names = {r["name"] for r in db.execute("SELECT name FROM trusted_writers")}
    TRUSTED_WRITERS.clear()
    TRUSTED_WRITERS.update(BUILTIN_WRITERS | names)
    CUSTOM_WRITERS.clear()
    CUSTOM_WRITERS.update(names)


def suppress_flusher():
    while True:
        time.sleep(10)
        try:
            for rid, n in list(SUP_HITS.items()):
                if n:
                    with LOCK:
                        db.execute("UPDATE suppress SET hits=COALESCE(hits,0)+?, last_hit=? WHERE id=?",
                                   (n, SUP_LAST.get(rid, time.time()), rid))
                        db.commit()
                    SUP_HITS[rid] -= n
            load_suppress()                      # also drops rules that have expired
        except Exception as ex:
            print("[tuning]", ex)


def is_suppressed(e):
    proc = e["extra"].get("process")
    for r in SUP:
        if r["source"] == e["source"] and r["host"] == e["host"] and r["msg"] == e["desc"] \
                and (not r["process"] or r["process"] == proc):
            SUP_HITS[r["id"]] += 1
            SUP_LAST[r["id"]] = time.time()
            return True
    return False


def tune(e):
    """Built-in knowledge of harmless Windows behaviour. Returns None to drop the event."""
    x = e["extra"]
    f = (x.get("file") or "").lower()
    if os.path.basename(f.replace("\\", "/")).startswith("__psscriptpolicytest_"):
        TUNED["dropped"] += 1                      # PowerShell's own execution-policy self test
        return None
    e["notes"] = []
    if e["source"] == "wazuh" and f:
        writer = (x.get("process") or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
        if (writer in TRUSTED_WRITERS or f.startswith(TRUSTED_PATHS)) and e["base"] > 20:
            e["base0"] = e["base"]
            e["notes"].append(f"Tuned down {e['base']} to 20: file written by a trusted Windows component "
                              f"({writer or 'update path'})")
            e["base"] = 20
            TUNED["lowered"] += 1
    return e


def enrich(e):
    now, src, host = e["t"], e["src_ip"], e["host"]
    d = e["desc"].lower()
    base0 = e.pop("base0", e["base"])
    score = e["base"]
    parts = [[f"Base severity ({e['source']})", base0]]
    reasons = [f"Base severity from {e['source']}: {base0}"]

    if e["extra"].get("observation"):
        score = e["base"]
        reasons = ["Suricata network flow observation; alert correlation intentionally skipped"]
        parts = [["Base severity (Suricata flow)", score]]
        e.update(
            score=score, mitre=[], reasons=reasons, parts=parts,
            correlated=False, severity=sev(score),
            seen=datetime.now().isoformat(timespec="seconds")
        )
        return e

    if base0 != e["base"]:
        parts.append(["Tuned down (trusted Windows component)", e["base"] - base0])
    reasons += e.pop("notes", [])
    mitre = set(e["mitre"])
    fail, success = is_fail_text(d, e["groups"]), is_success_text(d, e["groups"])
    scan = "T1046" in mitre
    correlated = False

    def bump(label, delta, why):
        nonlocal score
        score += delta
        parts.append([label, delta])
        reasons.append(why)

    if e["source"] == "zeek" and src:                      # port-scan heuristic
        dq = zports[src]
        dq.append((now, e.get("port")))
        while dq and now - dq[0][0] > 60:
            dq.popleft()
        if len({p for _, p in dq}) >= 15:
            scan = True
            mitre.add("T1046")
            why = "Zeek: 15+ distinct ports from one source in 60s (port scan)"
            if score < 60:
                bump("Port-scan pattern (Zeek)", 60 - score, why)
            else:
                reasons.append(why)
    if scan and src:
        recent_scans[src] = now

    dq = fp[(e["source"], host, e["desc"])]               # noisy-rule detection
    dq.append(now)
    n = recent(dq, now, 3600)
    if n >= 20 and not (fail or success or scan):
        cap = 15 if n >= 100 else 30
        if score > cap:
            TUNED["capped"] += 1
            bump("Noise cap (alert repeats)", cap - score,
                 f"Same alert fired {n} times in the last hour on {host}: likely background noise (score capped at {cap})")

    if fail and src:                                       # brute force
        dq = fails[src]
        dq.append(now)
        recent(dq, now, 900)
        n5 = sum(1 for t in dq if 0 <= now - t <= 300)
        if n5 >= 5:
            mitre.add("T1110")
            bump("Brute force (5+ failed logins in 5 min)", 20, f"{n5} failed logins from {src} within 5 min (brute force)")
    if success and src:                                    # success after many failures
        n10 = sum(1 for t in fails[src] if 0 <= now - t <= 600)
        if n10 >= 5:
            mitre.update(("T1078", "T1110"))
            why = f"Successful login from {src} right after {n10} failed attempts: possible account compromise"
            if score < 90:
                bump("Success after repeated failures (possible compromise)", 90 - score, why)
            else:
                reasons.append(why)
            correlated = True

    if src and not scan and 0 <= now - recent_scans.get(src, -1e12) < 600:   # recon, then attack
        if fail:
            bump("Failed login after a network scan", 25, f"Failed login follows a network scan from {src} (correlated)")
            correlated = True
        elif score >= 25:
            bump("Follow-on activity after a scan", 15, f"Follow-on activity from {src} within 10 min of a scan from the same address")
            correlated = True

    if any(w in d for w in DROP_WORDS) and score >= 40:    # file drop, then execution (Windows)
        host_drops[host] = now
    elif any(w in d for w in EXEC_WORDS) and 0 <= now - host_drops.get(host, -1e12) < 300:
        mitre.add("T1204")
        bump("Execution after a suspicious file drop", 20, f"Program execution within 5 min of a suspicious file drop on {host}")
        correlated = True

    if src and score >= 25:                                # two different sensors agree
        others = sorted(s for s, t in sensors[src].items() if s != e["source"] and 0 <= now - t < 600)
        if others:
            bump("Seen by two sensors", 15, f"{src} also flagged by {', '.join(others)} within 10 min (cross-sensor confirmation)")
            correlated = True
        sensors[src][e["source"]] = now

    if score > 100:
        parts.append(["Capped at 100", 100 - score])
        score = 100
    e.update(score=score, mitre=sorted(mitre), reasons=reasons, parts=parts, correlated=correlated, severity=sev(score),
             seen=datetime.now().isoformat(timespec="seconds"))
    return e


def rebuild_state():
    """Restore correlation memory from stored events so a restart does not forget recent activity."""
    now = time.time()
    with LOCK:
        rows = db.execute("SELECT t,source,host,src_ip,msg,mitre,score FROM events WHERE t>=? ORDER BY t",
                          (now - 3600,)).fetchall()
    for r in rows:
        t, src, d = r["t"], r["src_ip"], (r["msg"] or "").lower()
        fp[(r["source"], r["host"], r["msg"])].append(t)
        if now - t > 900:
            continue
        if src and "T1046" in json.loads(r["mitre"]):
            recent_scans[src] = t
        if src and is_fail_text(d, ()):
            fails[src].append(t)
        if src and r["score"] >= 25:
            sensors[src][r["source"]] = t
        if r["score"] >= 40 and any(w in d for w in DROP_WORDS):
            host_drops[r["host"]] = t


# ---------- 3. Threat intelligence ----------
_local = {"mtime": 0, "set": set()}


def local_iocs():
    try:
        m = os.path.getmtime(LOCAL_FILE)
    except OSError:
        return set()
    if m != _local["mtime"]:
        lines = (l.split("#")[0].strip().lower() for l in open(LOCAL_FILE))
        _local.update(mtime=m, set={l for l in lines if l})
    return _local["set"]


def apply_ti(eid, provider, detail, boost, kind="", ind="", info=None, url="", stats=None):
    with LOCK:
        r = db.execute("SELECT score,ti,reasons,parts FROM events WHERE id=?", (eid,)).fetchone()
        if not r:
            return
        ti, reasons, parts = json.loads(r["ti"]), json.loads(r["reasons"]), json.loads(r["parts"] or "[]")
        if any(x["p"] == provider and x["d"] == detail for x in ti):
            return
        ti.append({"p": provider, "d": detail, "k": kind, "i": ind, "info": info or [], "url": url,
                   "stats": stats, "t": time.time()})
        reasons.append(f"Threat intel ({provider}): {detail}. Context only, not proof of compromise.")
        score = min(100, r["score"] + boost)
        parts.append([f"Threat intel: {provider}", score - r["score"]])
        db.execute("UPDATE events SET score=?,severity=?,ti=?,reasons=?,parts=? WHERE id=?",
                   (score, sev(score), json.dumps(ti), json.dumps(reasons), json.dumps(parts), eid))
        db.commit()


def http(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def fdate(ts):
    try:
        return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d")
    except Exception:
        return None


def pairs(*items):
    return [[k, str(v)] for k, v in items if v not in (None, "", [], "None")]


def q_threatfox(kind, ind):
    body = {"query": "search_hash", "hash": ind} if kind == "hash" else \
           {"query": "search_ioc", "search_term": ind, "exact_match": True}
    d = http("https://threatfox-api.abuse.ch/api/v1/", json.dumps(body).encode(),
             {"Auth-Key": ABUSECH_KEY, "Content-Type": "application/json"})
    if d.get("query_status") == "ok" and d.get("data"):
        x = d["data"][0]
        conf = int(x.get("confidence_level") or 0)
        info = pairs(("Malware family", x.get("malware_printable")), ("Aliases", x.get("malware_alias")),
                     ("Threat type", x.get("threat_type_desc") or x.get("threat_type")),
                     ("Indicator type", x.get("ioc_type_desc") or x.get("ioc_type")),
                     ("Confidence", f"{conf}%"), ("First seen", (x.get("first_seen") or "")[:10]),
                     ("Last seen", (x.get("last_seen") or "")[:10]), ("Reported by", x.get("reporter")),
                     ("Tags", ", ".join((x.get("tags") or [])[:8])), ("Records found", len(d["data"])),
                     ("Reference", x.get("reference")))
        url = f"https://threatfox.abuse.ch/ioc/{x['id']}/" if x.get("id") else ""
        return dict(match=True, boost=30 if conf >= 75 else 15, info=info, url=url,
                    detail=f"{x.get('malware_printable', 'malware')} ({x.get('threat_type', '')}, confidence {conf}%)")
    return dict(match=False, detail="no record in ThreatFox")


def q_vt(kind, ind):
    path = "files" if kind == "hash" else "ip_addresses"
    url = f"https://www.virustotal.com/gui/{'file' if kind == 'hash' else 'ip-address'}/{ind}"
    try:
        d = http(f"https://www.virustotal.com/api/v3/{path}/{ind}", headers={"x-apikey": VT_KEY})
    except urllib.error.HTTPError as ex:
        if ex.code == 404:
            return dict(match=False, detail="not found in VirusTotal")
        raise
    a = d["data"]["attributes"]
    st = a.get("last_analysis_stats", {})
    bad, sus = st.get("malicious", 0), st.get("suspicious", 0)
    total = sum(v for v in st.values() if isinstance(v, int))
    det = f"{bad} malicious, {sus} suspicious of {total} engines"
    tags = ", ".join((a.get("tags") or [])[:8])
    if kind == "hash":
        pc = a.get("popular_threat_classification") or {}
        cat = ((pc.get("popular_threat_category") or [{}])[0]).get("value")
        size = a.get("size")
        info = pairs(("File name", a.get("meaningful_name") or (a.get("names") or [None])[0]),
                     ("File type", a.get("type_description")),
                     ("Size", f"{size / 1024:.1f} KB" if size else None),
                     ("Threat label", pc.get("suggested_threat_label")), ("Category", cat), ("Detections", det),
                     ("First seen", fdate(a.get("first_submission_date"))),
                     ("Last scanned", fdate(a.get("last_analysis_date"))),
                     ("Community score", a.get("reputation")), ("Tags", tags))
    else:
        info = pairs(("Country", a.get("country")), ("Owner", a.get("as_owner")), ("ASN", a.get("asn")),
                     ("Network", a.get("network")), ("Detections", det),
                     ("Last scanned", fdate(a.get("last_analysis_date"))),
                     ("Community score", a.get("reputation")), ("Tags", tags))
    if bad + sus:
        return dict(match=True, boost=30 if bad >= 5 else 10, info=info, url=url,
                    stats=dict(bad=bad, sus=sus, total=total),
                    detail=f"{bad} engines flag it malicious, {sus} suspicious")
    return dict(match=False, info=info, url=url, stats=dict(bad=bad, sus=sus, total=total),
                detail=f"known to VirusTotal, 0 detections out of {total} engines")


PROVIDERS = [("ThreatFox", ABUSECH_KEY, q_threatfox, 0), ("VirusTotal", VT_KEY, q_vt, 16)]  # VT free: 4/min


def cache_get(key):
    with LOCK:
        r = db.execute("SELECT result,checked FROM ti_cache WHERE key=?", (key,)).fetchone()
    return json.loads(r["result"]) if r and time.time() - r["checked"] < 86400 else None


def cache_put(key, res):
    with LOCK:
        db.execute("INSERT OR REPLACE INTO ti_cache VALUES(?,?,?)", (key, json.dumps(res), time.time()))
        db.commit()


def ti_note(name, ind, status, detail="", info=None, url="", kind="", stats=None):
    st, now = TI_STATS[name], time.time()
    TI_CALLS[name].append(now)
    if status == "error":
        st["errors"] += 1
        st["last_error"], st["last_error_t"] = detail[:200], now
    else:
        st["lookups"] += 1
        st["matches"] += status == "match"
        st["last_ok"] = now
    TI_LOG.appendleft(dict(t=now, p=name, ind=ind, kind=kind, status=status, detail=detail[:160],
                           info=info, url=url, stats=stats))


def ti_worker():
    last = {}
    while True:
        eid, kind, ind = TIQ.get()
        for name, key, fn, gap in PROVIDERS:
            if not key:
                continue
            ck = f"v3|{name}|{ind}"
            res = cache_get(ck)
            if res is None:
                time.sleep(max(0, gap - (time.time() - last.get(name, 0))))
                try:
                    res = fn(kind, ind)
                except Exception as ex:
                    print(f"[TI] {name} lookup failed for {ind}: {ex}")
                    ti_note(name, ind, "error", str(ex), kind=kind)
                    continue
                last[name] = time.time()
                cache_put(ck, res)
                ti_note(name, ind, "match" if res.get("match") else "clean", res.get("detail", ""),
                        res.get("info"), res.get("url", ""), kind, res.get("stats"))
            if res.get("match"):
                apply_ti(eid, name, res["detail"], res["boost"], kind, ind, res.get("info"), res.get("url", ""), res.get("stats"))


def ti_dispatch(eid, ev):
    iocs = {("ip", x) for x in (ev["src_ip"], ev["dest_ip"], ev["extra"].get("dst_ip")) if x}
    if ev["extra"].get("sha256"):
        iocs.add(("hash", ev["extra"]["sha256"]))
    for kind, ind in iocs:
        if ind.lower() in local_iocs():
            apply_ti(eid, "Local IOC list", f"{ind} is on your blocklist", 30)
        if (kind == "hash" or is_public(ind)) and (ABUSECH_KEY or VT_KEY):
            try:
                TIQ.put_nowait((eid, kind, ind))
            except queue.Full:
                pass


def process(source, raw):
    ev = normalize(source, raw)
    if not ev:
        return None
    ev["t"] = event_time(ev["ts"])
    hb = int(ev["t"] // 3600)
    if is_suppressed(ev):
        HIDDEN[hb] += 1
        return None
    ev = tune(ev)
    if ev is None:
        HIDDEN[hb] += 1
        return None
    with LOCK:
        eid = save_event(enrich(ev))
    ti_dispatch(eid, ev)
    return ev


# ---------- 4. Log tailers (resume where they stopped) ----------
def get_pos(path):
    with LOCK:
        r = db.execute("SELECT pos FROM offsets WHERE path=?", (path,)).fetchone()
    return r["pos"] if r else None


def set_pos(path, pos):
    with LOCK:
        db.execute("INSERT OR REPLACE INTO offsets(path,pos) VALUES(?,?)", (path, pos))
        db.commit()


def tail(path, source):
    while not os.path.exists(path):
        time.sleep(5)
    with open(path, "r", errors="ignore") as f:
        saved = get_pos(path)
        if saved is None:
            for line in deque(iter(f.readline, ""), maxlen=BACKFILL_LINES):
                try:
                    process(source, json.loads(line))
                except Exception:
                    pass
            set_pos(path, f.tell())
        elif saved > os.path.getsize(path):
            f.seek(0)
        else:
            f.seek(saved)
        count = 0
        while True:
            pos = f.tell()
            line = f.readline()
            if not line or not line.endswith("\n"):
                f.seek(pos)
                set_pos(path, pos)
                time.sleep(1)
                continue
            try:
                process(source, json.loads(line))
            except Exception:
                pass
            count += 1
            if count % 200 == 0:
                set_pos(path, f.tell())


def tail_wazuh_zeek_archives():
    path = WAZUH_ARCHIVES

    while not os.path.exists(path):
        time.sleep(5)

    with open(path, "r", errors="replace") as f:
        saved = get_pos(path)

        # Start at EOF on first run to avoid replaying old archive records.
        if saved is None or saved > os.path.getsize(path):
            f.seek(0, 2)
            set_pos(path, f.tell())
        else:
            f.seek(saved)

        count = 0
        while True:
            pos = f.tell()
            line = f.readline()

            if not line or not line.endswith("\n"):
                f.seek(pos)
                time.sleep(1)
                continue

            try:
                record = json.loads(line)
                agent = record.get("agent", {})

                if (record.get("location") == "/opt/zeek/logs/current/conn.log"
                        and str(agent.get("id")) == "002"):
                    raw = json.loads(record.get("full_log", "{}"))
                    if isinstance(raw, dict):
                        process("zeek", raw)

            except (json.JSONDecodeError, TypeError, ValueError):
                pass

            count += 1
            if count % 100 == 0:
                set_pos(path, f.tell())


@asynccontextmanager
async def lifespan(app):
    load_trusted()
    load_suppress()
    rebuild_state()
    threading.Thread(target=suppress_flusher, daemon=True).start()
    threading.Thread(target=ti_worker, daemon=True).start()
    for p, s in (
        (WAZUH_ALERTS, "wazuh"),
        (SURICATA_EVE, "suricata"),
        (ZEEK_CONN_LOG, "zeek")
    ):
        threading.Thread(target=tail, args=(p, s), daemon=True).start()
    threading.Thread(target=tail_wazuh_zeek_archives, daemon=True).start()
    yield


app = FastAPI(title="Mini SOC Engine", lifespan=lifespan)


# ---------- 5. API ----------
def to_dict(r):
    d = dict(r)
    d["desc"] = d.pop("msg")
    for k in ("mitre", "reasons", "extra", "ti", "parts"):
        d[k] = json.loads(d[k] or "null") or ([] if k != "extra" else {})
    d["correlated"] = bool(d["correlated"])
    return d


@app.post("/api/ingest/{source}")
async def ingest(source: str, request: Request):
    if source not in ("wazuh", "suricata", "zeek"):
        raise HTTPException(400, "source must be wazuh, suricata or zeek")
    return {"accepted": bool(process(source, await request.json()))}


CASE_STATES = ("new", "investigating", "resolved", "false_positive")


def fp_of(source, host, src_ip, msg, process):
    return "|".join(str(x or "") for x in (source, host, src_ip, msg, process))


def case_info(stored, t):
    if not stored:
        return dict(status="new", note="", status_updated=None, reopened=False)
    st, reopened = stored["status"], False
    if st == "resolved" and t > stored["updated"]:       # new activity after it was closed
        st, reopened = "new", True
    return dict(status=st, note=stored["note"] or "", status_updated=stored["updated"], reopened=reopened)


@app.get("/api/alerts")
def alerts(hours: float = 24, source: str = "", severity: str = "", q: str = "", min_score: int = 0,
           ti_only: bool = False, corr_only: bool = False, limit: int = 300, host: str = "", status: str = "",
           t_from: float = 0, t_to: float = 0):
    c, a = ["t>=?", "score>=?"], [t_from or time.time() - hours * 3600, min_score]
    if t_to:
        c.append("t<=?"); a.append(t_to)
    if source:
        c.append("source=?"); a.append(source)
    if severity:
        c.append("severity=?"); a.append(severity)
    if host:
        c.append("host=?"); a.append(host)
    if q:
        c.append("(host LIKE ? OR src_ip LIKE ? OR msg LIKE ?)"); a += [f"%{q}%"] * 3
    if ti_only:
        c.append("ti!='[]'")
    if corr_only:
        c.append("correlated=1")
    sql = f"""SELECT * FROM (SELECT *, COUNT(*) OVER w n, MIN(t) OVER w first_t,
        ROW_NUMBER() OVER (PARTITION BY source,host,src_ip,msg,json_extract(extra,'$.process') ORDER BY t DESC, id DESC) rn
        FROM events WHERE {' AND '.join(c)} WINDOW w AS (PARTITION BY source,host,src_ip,msg,json_extract(extra,'$.process')))
        WHERE rn=1 ORDER BY t DESC, id DESC LIMIT ?"""
    with LOCK:
        rows = db.execute(sql, a + [1000 if status else min(limit, 1000)]).fetchall()
        cases = {r["fp"]: r for r in db.execute("SELECT fp,status,note,updated FROM case_status").fetchall()}
    out = []
    for r in rows:
        d = to_dict(r)
        d["count"] = d.pop("n")
        d["severity"] = sev(d["score"])
        d.update(case_info(cases.get(fp_of(d["source"], d["host"], d["src_ip"], d["desc"], d["extra"].get("process"))), d["t"]))
        if status and not (d["status"] in ("new", "investigating") if status == "open" else d["status"] == status):
            continue
        out.append(d)
    return out[:limit]


@app.get("/api/event/{eid}")
def event(eid: int):
    with LOCK:
        r = db.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
        if not r:
            raise HTTPException(404, "not found")
        rel = db.execute("""SELECT t,extra,score FROM events WHERE source=? AND host IS ? AND src_ip IS ?
                            AND msg=? AND json_extract(extra,'$.process') IS ? ORDER BY t DESC LIMIT 15""",
                         (r["source"], r["host"], r["src_ip"], r["msg"],
                          json.loads(r["extra"] or "{}").get("process"))).fetchall()
    d = to_dict(r)
    d["related"] = [{"t": x["t"], "score": x["score"], "extra": json.loads(x["extra"] or "{}")} for x in rel]
    key = fp_of(d["source"], d["host"], d["src_ip"], d["desc"], d["extra"].get("process"))
    with LOCK:
        stored = db.execute("SELECT fp,status,note,updated FROM case_status WHERE fp=?", (key,)).fetchone()
        hist = db.execute("SELECT t,status,note FROM case_notes WHERE fp=? ORDER BY t DESC, id DESC LIMIT 25", (key,)).fetchall()
    d.update(case_info(stored, d["t"]))
    d["history"] = [dict(x) for x in hist]
    return d


@app.get("/api/overview")
def overview(hours: float = 24):
    NB = 48
    now = time.time()
    since = now - hours * 3600
    bucket = hours * 3600 / NB
    with LOCK:
        rows = db.execute("SELECT t,severity,source,host,src_ip,score,mitre,ti,correlated,msg FROM events WHERE t>=?",
                          (since,)).fetchall()
        psince, prev = since - hours * 3600, [0] * NB
        for b, cn in db.execute("SELECT CAST((t-?)/? AS INTEGER) b, COUNT(*) FROM events WHERE t>=? AND t<? GROUP BY b",
                                (psince, bucket, psince, since)):
            if 0 <= b < NB:
                prev[b] = cn
        health = {r["source"]: dict(last_t=r["lt"], epm=(r["c5"] or 0) / 5) for r in
                  db.execute("SELECT source, MAX(t) lt, SUM(t>=?) c5 FROM events GROUP BY source", (now - 300,))}
        bd = {
            "wazuh": [[r[0], r[1]] for r in db.execute(
                "SELECT host, COUNT(*) n FROM events WHERE source='wazuh' AND t>=? GROUP BY host ORDER BY n DESC LIMIT 4", (since,))],
            "suricata": [[r[0], r[1]] for r in db.execute(
                "SELECT COALESCE(json_extract(extra,'$.category'),'uncategorized') c, COUNT(*) n FROM events "
                "WHERE source='suricata' AND t>=? GROUP BY c ORDER BY n DESC LIMIT 4", (since,))],
            "zeek": [[r[0], r[1]] for r in db.execute(
                "SELECT COALESCE(json_extract(extra,'$.service'),'port '||COALESCE(json_extract(extra,'$.port'),'?')) c, "
                "COUNT(*) n FROM events WHERE source='zeek' AND t>=? GROUP BY c ORDER BY n DESC LIMIT 4", (since,))]}
        mk = []
        for typ, cond in (("brute", "reasons LIKE '%brute force%'"), ("ti", "ti!='[]'"), ("chain", "correlated=1 AND score>=70")):
            for r in db.execute(f"SELECT id,t,msg FROM events WHERE t>=? AND {cond} ORDER BY t LIMIT 300", (since,)):
                mk.append((typ, r["id"], r["t"], r["msg"]))
    tl = [dict(t=since + i * bucket, high=0, medium=0, low=0, corr=0, ti=0, src={}, top=None) for i in range(NB)]
    ips, hosts, mit, src = Counter(), Counter(), Counter(), Counter()
    srcsev = defaultdict(lambda: dict(high=0, medium=0, low=0))
    k = dict(total=len(rows), high=0, medium=0, low=0, correlated=0, ti=0)
    for r in rows:
        k[r["severity"]] += 1
        k["correlated"] += r["correlated"]
        k["ti"] += r["ti"] != "[]"
        b = tl[min(NB - 1, max(0, int((r["t"] - since) // bucket)))]
        b[r["severity"]] += 1
        b["corr"] += r["correlated"]
        b["ti"] += r["ti"] != "[]"
        b["src"][r["source"]] = b["src"].get(r["source"], 0) + 1
        if b["top"] is None or r["score"] > b["top"]["score"]:
            b["top"] = dict(desc=r["msg"], score=r["score"])
        srcsev[r["source"]][r["severity"]] += 1
        src[r["source"]] += 1
        if r["score"] >= 40 and r["src_ip"]:
            ips[r["src_ip"]] += 1
        if r["host"]:
            hosts[r["host"]] += 1
        mit.update(json.loads(r["mitre"]))
    seen, markers = set(), []
    for typ, i, t, m in mk:
        bi = min(NB - 1, max(0, int((t - since) // bucket)))
        if (typ, bi) not in seen:
            seen.add((typ, bi))
            markers.append(dict(type=typ, i=bi, id=i, t=t, title=m))
    return dict(kpi=k, timeline=tl, bucket=bucket, hours=hours, prev_series=prev, prev_total=sum(prev),
                markers=markers[:30], health=health, breakdown=bd, srcsev=dict(srcsev), sources=dict(src),
                top_ips=ips.most_common(6), top_hosts=hosts.most_common(6), mitre=mit.most_common(12),
                ti_queue=TIQ.qsize(), ti_stats=TI_STATS,
                tuning=dict(rules=len(SUP), auto_dropped=TUNED['dropped'], auto_lowered=TUNED['lowered']),
                feeds=dict(local=len(local_iocs()), threatfox=bool(ABUSECH_KEY), virustotal=bool(VT_KEY)))


@app.get("/api/chain/{eid}")
def chain(eid: int):
    with LOCK:
        r = db.execute("SELECT t,host,src_ip,source,msg FROM events WHERE id=?", (eid,)).fetchone()
        if not r:
            raise HTTPException(404, "not found")
        col, val = ("src_ip", r["src_ip"]) if r["src_ip"] else ("host", r["host"])
        rows = db.execute(f"SELECT id,t,source,host,msg,score FROM events WHERE ({col}=? OR id=?) AND t BETWEEN ? AND ? "
                          "AND (score>=25 OR id=?) ORDER BY t", (val, eid, r["t"] - 900, r["t"] + 300, eid)).fetchall()
    steps = []
    for x in rows:
        last = steps[-1] if steps else None
        me = (x["source"], x["host"], x["msg"]) == (r["source"], r["host"], r["msg"])
        if last and (last["source"], last["host"], last["desc"]) == (x["source"], x["host"], x["msg"]):
            last["count"] += 1
            last["t_end"] = x["t"]
            last["score"] = max(last["score"], x["score"])
        else:
            steps.append(dict(id=x["id"], t=x["t"], t_end=x["t"], source=x["source"], host=x["host"],
                              desc=x["msg"], score=x["score"], count=1, me=me))
    for p in steps:
        p["severity"] = sev(p["score"])
    return steps[-14:]


@app.get("/api/iocs")
def iocs_list():
    return sorted(local_iocs())


@app.post("/api/iocs/add")
async def iocs_add(request: Request):
    ind = str((await request.json()).get("indicator", "")).strip().lower()
    if not IOC_RE.match(ind):
        raise HTTPException(400, "Enter a valid IP, domain or SHA256 (no spaces)")
    txt = open(LOCAL_FILE).read() if os.path.exists(LOCAL_FILE) else ""
    with open(LOCAL_FILE, "a") as f:
        f.write(("" if not txt or txt.endswith("\n") else "\n") + ind + "\n")
    _local["mtime"] = 0
    return {"ok": True}


@app.post("/api/iocs/remove")
async def iocs_remove(request: Request):
    ind = str((await request.json()).get("indicator", "")).strip().lower()
    keep = [l for l in open(LOCAL_FILE) if l.split("#")[0].strip().lower() != ind]
    open(LOCAL_FILE, "w").writelines(keep)
    _local["mtime"] = 0
    return {"ok": True}


class SupIn(BaseModel):
    id: int
    by_process: bool = False
    expires_days: float = 0


class ToggleIn(BaseModel):
    id: int
    enabled: bool


class TrustIn(BaseModel):
    name: str
    remove: bool = False


class IdIn(BaseModel):
    id: int


class IocIn(BaseModel):
    indicator: str


UNDO = {}


def match_clause(source, host, msg, proc):
    q, a = "source=? AND host IS ? AND msg=?", [source, host, msg]
    if proc:
        q += " AND json_extract(extra,'$.process')=?"
        a.append(proc)
    return q, a


@app.get("/api/suppress")
def suppress_list():
    now = time.time()
    with LOCK:
        rows = db.execute("SELECT id,source,host,msg,process,created,enabled,expires,hits,last_hit,removed "
                          "FROM suppress ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["hits"] = (d["hits"] or 0) + SUP_HITS[d["id"]]
        d["last_hit"] = SUP_LAST.get(d["id"], d["last_hit"])
        d["removed"] = d["removed"] or 0
        d["state"] = "disabled" if not d["enabled"] else "expired" if d["expires"] and d["expires"] < now else "active"
        out.append(d)
    return out


@app.get("/api/suppress/preview")
def suppress_preview(id: int, by_process: bool = False):
    with LOCK:
        r = db.execute("SELECT source,host,msg,extra FROM events WHERE id=?", (id,)).fetchone()
        if not r:
            raise HTTPException(404, "event not found")
        proc = json.loads(r["extra"] or "{}").get("process") if by_process else None
        q, a = match_clause(r["source"], r["host"], r["msg"], proc)
        n = db.execute("SELECT COUNT(*) FROM events WHERE " + q, a).fetchone()[0]
    return {"count": n}


@app.post("/api/suppress")
def suppress_add(b: SupIn):
    with LOCK:
        r = db.execute("SELECT source,host,msg,extra FROM events WHERE id=?", (b.id,)).fetchone()
        if not r:
            raise HTTPException(404, "event not found")
        proc = json.loads(r["extra"] or "{}").get("process") if b.by_process else None
        if b.by_process and not proc:
            raise HTTPException(400, "this event has no process field")
        expires = time.time() + b.expires_days * 86400 if b.expires_days > 0 else None
        cur = db.execute("INSERT INTO suppress(source,host,msg,process,created,enabled,expires,hits,removed) "
                         "VALUES(?,?,?,?,?,1,?,0,0)", (r["source"], r["host"], r["msg"], proc, time.time(), expires))
        rid = cur.lastrowid
        q, a = match_clause(r["source"], r["host"], r["msg"], proc)
        gone = db.execute("SELECT * FROM events WHERE " + q, a).fetchall()
        UNDO.clear()
        UNDO[rid] = [tuple(x) for x in gone]
        db.execute("DELETE FROM events WHERE " + q, a)
        db.execute("UPDATE suppress SET removed=? WHERE id=?", (len(gone), rid))
        db.commit()
    load_suppress()
    return {"removed": len(gone), "rule": rid}


@app.post("/api/suppress/undo")
def suppress_undo(b: IdIn):
    rows = UNDO.pop(b.id, None)
    if rows is None:
        raise HTTPException(404, "nothing to undo")
    with LOCK:
        for row in rows:
            db.execute("INSERT OR IGNORE INTO events VALUES (" + ",".join("?" * len(row)) + ")", row)
        db.execute("DELETE FROM suppress WHERE id=?", (b.id,))
        db.commit()
    load_suppress()
    return {"restored": len(rows)}


@app.post("/api/suppress/toggle")
def suppress_toggle(b: ToggleIn):
    with LOCK:
        db.execute("UPDATE suppress SET enabled=? WHERE id=?", (int(b.enabled), b.id))
        db.commit()
    load_suppress()
    return {"ok": True}


@app.post("/api/suppress/remove")
def suppress_remove(b: IdIn):
    with LOCK:
        db.execute("DELETE FROM suppress WHERE id=?", (b.id,))
        db.commit()
    load_suppress()
    return {"ok": True}


@app.post("/api/trusted")
def trusted_set(b: TrustIn):
    n = b.name.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.\-]{1,64}", n):
        raise HTTPException(400, "invalid process name")
    with LOCK:
        if b.remove:
            db.execute("DELETE FROM trusted_writers WHERE name=?", (n,))
        else:
            db.execute("INSERT OR IGNORE INTO trusted_writers VALUES(?)", (n,))
        db.commit()
    load_trusted()
    return {"ok": True}


@app.get("/api/noisy")
def noisy(hours: float = 24):
    since = time.time() - hours * 3600
    with LOCK:
        rows = db.execute("SELECT MAX(id) id, source, host, msg, json_extract(extra,'$.process') proc, COUNT(*) n, "
                          "MAX(score) mx, MAX(correlated) corr FROM events WHERE t>=? GROUP BY source,host,msg,proc "
                          "HAVING n>=5 ORDER BY n DESC LIMIT 6", (since,)).fetchall()
    return [dict(id=r["id"], source=r["source"], host=r["host"], desc=r["msg"], proc=r["proc"], count=r["n"],
                 risky=bool(r["corr"]) or r["mx"] >= 70) for r in rows]


@app.get("/api/tuning")
def tuning():
    h0 = int(time.time() // 3600) - 23
    kept, down = [0] * 24, [0] * 24
    with LOCK:
        for t, dg in db.execute("SELECT t, (reasons LIKE '%Tuned down%' OR reasons LIKE '%score capped%') "
                                "FROM events WHERE t>=?", (h0 * 3600,)):
            i = int(t // 3600) - h0
            if 0 <= i < 24:
                kept[i] += 1
                down[i] += dg
    hidden = [HIDDEN.get(h0 + i, 0) for i in range(24)]
    rules = suppress_list()
    nk, nd, nh = sum(kept), sum(down), sum(hidden)
    tiles = dict(rules_active=sum(1 for r in rules if r["state"] == "active"), hidden=nh, downgraded=nd,
                 reduction=round(100 * (nh + nd) / (nh + nk)) if nh + nk else 0)
    return dict(tiles=tiles, hourly=dict(hours=[(h0 + i) * 3600 for i in range(24)], kept=kept, down=down, hidden=hidden),
                rules=rules, noisy=noisy(24), custom=sorted(CUSTOM_WRITERS),
                builtin=dict(writers=sorted(BUILTIN_WRITERS), paths=list(TRUSTED_PATHS),
                             patterns=["__PSScriptPolicyTest_*.ps1 (PowerShell self-test files)"],
                             noise=["An alert that repeats 20+ times in an hour on one host is capped at a score of 30, and 100+ times at 15.",
                                    "Failed logins, port scans and successful logins are never capped."]))


TI_KEYS = {"ThreatFox": "https://auth.abuse.ch/", "VirusTotal": "https://www.virustotal.com/gui/my-apikey"}


@app.get("/api/ti/status")
def ti_status():
    now = time.time()
    on = {"ThreatFox": bool(ABUSECH_KEY), "VirusTotal": bool(VT_KEY)}
    out = []
    for n in TI_KEYS:
        dq = TI_CALLS[n]
        while dq and now - dq[0] > 86400:
            dq.popleft()
        quota = dict(per_min=4, used_min=sum(1 for t in dq if now - t < 60), per_day=500, used_day=len(dq)) \
            if n == "VirusTotal" else None
        out.append(dict(name=n, on=on[n], keyurl=TI_KEYS[n], quota=quota, **TI_STATS[n]))
    return dict(providers=out, log=list(TI_LOG), local=len(local_iocs()), queue=TIQ.qsize())


@app.post("/api/ti/test")
def ti_test(b: IocIn):
    ind = b.indicator.strip().lower()
    if re.fullmatch(r"[a-f0-9]{64}", ind):
        kind = "hash"
    else:
        try:
            ipaddress.ip_address(ind)
            kind = "ip"
        except ValueError:
            raise HTTPException(400, "Enter an IP address or a SHA256 hash")
    out = []
    if ind in local_iocs():
        out.append(dict(p="Local IOC list", status="match", detail="on your blocklist"))
    if kind == "ip" and not is_public(ind):
        out.append(dict(p="ThreatFox / VirusTotal", status="skipped", detail="private IP: outside services cannot know it"))
        return {"results": out, "kind": kind, "indicator": ind}
    for name, key, fn, gap in PROVIDERS:
        if not key:
            out.append(dict(p=name, status="off", detail="no API key configured"))
            continue
        try:
            res = fn(kind, ind)
            st = "match" if res.get("match") else "clean"
            ti_note(name, ind, st, res.get("detail", ""), res.get("info"), res.get("url", ""), kind, res.get("stats"))
            out.append(dict(p=name, status=st, detail=res.get("detail", ""), info=res.get("info"),
                            url=res.get("url", ""), stats=res.get("stats"), t=time.time()))
        except Exception as ex:
            ti_note(name, ind, "error", str(ex), kind=kind)
            out.append(dict(p=name, status="error", detail=str(ex)[:150]))
    return {"results": out, "kind": kind, "indicator": ind}


class StIn(BaseModel):
    id: int
    status: str
    note: str = ""


@app.post("/api/status")
def status_set(b: StIn):
    if b.status not in CASE_STATES:
        raise HTTPException(400, "unknown status")
    with LOCK:
        r = db.execute("SELECT source,host,src_ip,msg,extra FROM events WHERE id=?", (b.id,)).fetchone()
        if not r:
            raise HTTPException(404, "event not found")
        key = fp_of(r["source"], r["host"], r["src_ip"], r["msg"], json.loads(r["extra"] or "{}").get("process"))
        prev = db.execute("SELECT status,note FROM case_status WHERE fp=?", (key,)).fetchone()
        note = b.note.strip()[:2000]
        if not prev or prev["status"] != b.status or note:
            db.execute("INSERT INTO case_notes(fp,t,status,note) VALUES(?,?,?,?)", (key, time.time(), b.status, note))
        db.execute("INSERT OR REPLACE INTO case_status VALUES(?,?,?,?)",
                   (key, b.status, note or (prev["note"] if prev else ""), time.time()))
        db.commit()
    return {"ok": True}


@app.get("/api/host")
def host_view(name: str, hours: float = 24):
    since = time.time() - hours * 3600
    with LOCK:
        rows = db.execute("SELECT t,severity,source,score,msg,mitre FROM events WHERE host=? AND t>=?",
                          (name, since)).fetchall()
    bucket = hours * 3600 / 24
    tl = [dict(t=since + i * bucket, high=0, medium=0, low=0) for i in range(24)]
    k = dict(total=len(rows), high=0, medium=0, low=0)
    mit, src, top = Counter(), Counter(), {}
    for r in rows:
        k[r["severity"]] += 1
        tl[min(23, max(0, int((r["t"] - since) // bucket)))][r["severity"]] += 1
        src[r["source"]] += 1
        mit.update(json.loads(r["mitre"]))
        c = top.setdefault(r["msg"], [0, 0])
        c[0] += 1
        c[1] = max(c[1], r["score"])
    best = sorted(top.items(), key=lambda kv: (-kv[1][1], -kv[1][0]))[:6]
    return dict(name=name, kpi=k, timeline=tl, sources=dict(src), mitre=mit.most_common(8),
                top=[dict(desc=m, count=v[0], score=v[1]) for m, v in best],
                first=min((r["t"] for r in rows), default=None), last=max((r["t"] for r in rows), default=None),
                alerts=alerts(hours=hours, host=name, limit=12))


def csv_safe(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@app.get("/api/export.csv")
def export_csv(hours: float = 24, source: str = "", severity: str = "", q: str = "", status: str = "",
               ti_only: bool = False, corr_only: bool = False, t_from: float = 0, t_to: float = 0):
    rows = alerts(hours=hours, source=source, severity=severity, q=q, status=status,
                  ti_only=ti_only, corr_only=corr_only, limit=1000, t_from=t_from, t_to=t_to)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["last_seen", "severity", "score", "status", "source", "host", "source_ip", "dest_ip", "alert",
                "occurrences", "mitre", "correlated", "threat_intel", "why_this_score", "analyst_note"])
    for e in rows:
        w.writerow([csv_safe(x) for x in (
            datetime.fromtimestamp(e["t"]).isoformat(sep=" ", timespec="seconds"), e["severity"], e["score"],
            e["status"], e["source"], e["host"], e["src_ip"], e["dest_ip"], e["desc"], e["count"],
            ";".join(e["mitre"]), e["correlated"], "; ".join(f"{t['p']}: {t['d']}" for t in e["ti"]),
            " | ".join(e["reasons"]), e["note"])])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="SecureVisionSOC_alerts.csv"'})


# ---------- 6. Dashboard ----------
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>SecureVisionSOC | Security Operations Dashboard</title>
<style>
:root{--ring:#16224a;--nodebg:#0e1833;--hi-t:#fca5a5;--me-t:#fcd34d;--lo-t:#86efac;--bg:#05080f;--panel:#0b1226;--panel2:#111b38;--line:#1b2a52;--tx:#e8eefc;--mu:#8fa0c4;--acc:#4f8cff;--acc2:#8bb4ff;
--hi:#ef4444;--me:#f59e0b;--lo:#22c55e;--wz:#3b82f6;--su:#a855f7;--ze:#14b8a6}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;color:var(--tx);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(1100px 600px at 78% -8%,#1b3fae59,transparent 60%),radial-gradient(800px 500px at -8% 28%,#0e2a7a45,transparent 60%),radial-gradient(900px 500px at 60% 105%,#13307a40,transparent 60%),var(--bg);background-attachment:fixed}
em{font-style:normal;background:linear-gradient(90deg,#4f8cff,#9cc0ff);-webkit-background-clip:text;background-clip:text;color:transparent}
nav{display:flex;align-items:center;gap:16px;padding:12px 28px;position:sticky;top:0;z-index:20;flex-wrap:wrap;background:#060b1acc;backdrop-filter:blur(14px);border-bottom:1px solid #1b2a5266}
.logo{display:flex;align-items:center;gap:9px;font-weight:700;font-size:18px;letter-spacing:.3px}.logo .lt{letter-spacing:.3px}.logo .lt span{color:var(--acc)}
.logo svg{width:26px;height:26px;filter:drop-shadow(0 0 8px #4f8cff)}
.links{display:flex;gap:4px;margin-left:18px}.links a{color:var(--mu);text-decoration:none;padding:6px 12px;border-radius:8px;font-size:13px}.links a:hover{color:#fff;background:#16224a}
.sp{flex:1}
.feed{text-decoration:none;cursor:pointer;font-size:11px;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--mu);background:#0b1226}.feed:hover{border-color:var(--acc)}
.feed.on{color:#86efac;border-color:#14532d;background:#052e1688}
.btn,button,select,input{background:#0e1730;color:var(--tx);border:1px solid var(--line);border-radius:10px;padding:7px 12px;font:inherit}
button{cursor:pointer}button:hover,select:hover{border-color:var(--acc)}input:focus,select:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px #4f8cff33}
.btn.primary{background:linear-gradient(135deg,#3b6bff,#1d4ed8);border-color:#3b6bff;color:#fff;font-weight:600;padding:10px 20px;border-radius:999px;box-shadow:0 0 24px #2563eb77}
.btn.primary:hover{box-shadow:0 0 34px #3b6bffaa}.btn.ghost{border-radius:999px}
.hero{max-width:1400px;margin:auto;padding:54px 28px 30px;display:grid;grid-template-columns:1.15fr .85fr;gap:30px;align-items:center}
.tagline{display:inline-flex;align-items:center;gap:10px;padding:5px 14px 5px 6px;border:1px solid var(--line);border-radius:999px;background:#0b1226aa;margin-bottom:18px}
.new{background:#2447c9;color:#fff;font-size:10px;font-weight:700;padding:2px 8px;border-radius:999px;letter-spacing:.6px}
.live{display:flex;align-items:center;gap:7px;color:var(--mu);font-size:12px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--lo);box-shadow:0 0 10px var(--lo)}.paused .dot{background:var(--mu);box-shadow:none}
.hero h1{font-size:clamp(30px,4.2vw,52px);line-height:1.1;margin:0 0 16px;letter-spacing:-.5px}
.hero p{color:var(--mu);font-size:16px;max-width:560px;margin:0 0 26px}.cta{display:flex;gap:12px;flex-wrap:wrap}
.hvis{display:flex;justify-content:center}.orb{position:relative;width:min(340px,70vw);aspect-ratio:1;display:grid;place-items:center}
.orb::before{content:"";position:absolute;inset:-34px;background:radial-gradient(circle,#2563eb66,transparent 65%);filter:blur(22px)}
.orb i{position:absolute;border-radius:50%;background:conic-gradient(from 0deg,#1d4ed8,#7fb0ff,#0a1a4d,#3b82f6,#0b2a8a,#1d4ed8);
-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 26px),#000 calc(100% - 25px));mask:radial-gradient(farthest-side,transparent calc(100% - 26px),#000 calc(100% - 25px));animation:spin 16s linear infinite;filter:drop-shadow(0 0 14px #3b82f6aa)}
.orb .r1{inset:0}.orb .r2{inset:34px;animation-duration:11s;animation-direction:reverse;opacity:.75}
.oc{position:relative;text-align:center}.oc small{display:block;color:var(--mu);text-transform:uppercase;font-size:10px;letter-spacing:1.2px}.oc b{font-size:22px}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes dash{to{stroke-dashoffset:-22}}
main{padding:0 28px 30px;max-width:1400px;margin:auto}
.grid{display:grid;gap:16px}.kpis{grid-template-columns:repeat(auto-fit,minmax(160px,1fr));margin-bottom:16px}
.kpi,.card{background:linear-gradient(180deg,#0e1833cc,#0a1124cc);border:1px solid var(--line);border-radius:16px;backdrop-filter:blur(8px);transition:.2s}
.kpi{padding:14px 18px;position:relative;overflow:hidden}.kpi::before{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:var(--c,var(--acc));box-shadow:0 0 16px var(--c,var(--acc))}
.kpi small{color:var(--mu);text-transform:uppercase;font-size:11px;letter-spacing:.8px}.kpi b{display:block;font-size:30px;margin-top:2px}
.card{padding:16px 18px;min-width:0}.card:hover,.kpi:hover{border-color:#2b47a0;box-shadow:0 10px 40px #1d4ed824}
.card h3{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--mu);font-weight:600}
.row2{grid-template-columns:2fr 1fr;margin-bottom:16px}.row3{grid-template-columns:repeat(3,1fr);margin-bottom:6px}
@media(max-width:1000px){.row2,.row3,.hero{grid-template-columns:1fr}.hvis{order:-1}}
.lst div{display:grid;grid-template-columns:1fr 44px;gap:8px;align-items:center;margin:8px 0;font-size:13px}
.lst .b{height:5px;background:#16224a;border-radius:3px;grid-column:1/3;margin-top:-3px}.lst .b i{display:block;height:100%;background:linear-gradient(90deg,#2563eb,#7fb0ff);border-radius:3px;box-shadow:0 0 8px #3b82f6}
.lst span:last-child{text-align:right;color:var(--mu)}
.chip{display:inline-block;background:#111b38;border:1px solid var(--line);border-radius:7px;padding:2px 9px;margin:2px;font-size:12px;color:#c7d6ff;text-decoration:none}.chip:hover{border-color:var(--acc);box-shadow:0 0 12px #4f8cff44}
.sh{margin:46px 0 18px}.sh.centered{text-align:center}.sh h2{margin:0 0 6px;font-size:clamp(24px,3vw,34px);letter-spacing:-.3px}.sh p{margin:0;color:var(--mu)}
.filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px;align-items:center}.filters label{color:var(--mu);font-size:13px;display:flex;gap:5px;align-items:center}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:16px;background:linear-gradient(180deg,#0e1833aa,#0a1124aa);backdrop-filter:blur(8px)}
table{width:100%;border-collapse:collapse}th{position:sticky;top:0;background:#0f1a3a;text-align:left;color:var(--mu);font-size:11px;text-transform:uppercase;letter-spacing:.7px;padding:12px}
td{padding:11px 12px;border-top:1px solid #16224a;vertical-align:top}tbody tr{cursor:pointer;transition:.15s}tbody tr:hover{background:#12204a;box-shadow:inset 3px 0 0 var(--acc)}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}
.pill.high{background:#450a0a;color:#fca5a5;box-shadow:0 0 12px #ef444455}.pill.medium{background:#451a03;color:#fcd34d}.pill.low{background:#052e16;color:#86efac}
.src{font-size:11px;padding:2px 8px;border-radius:6px;color:#fff}.src.wazuh{background:var(--wz)}.src.suricata{background:var(--su)}.src.zeek{background:var(--ze)}
.sc{display:flex;align-items:center;gap:7px;min-width:90px}.sc i{display:block;height:6px;border-radius:3px}.sc em{width:60px;background:#16224a;height:6px;border-radius:3px;display:block;-webkit-text-fill-color:initial}
.tag{font-size:10px;font-weight:700;padding:1px 7px;border-radius:5px;margin-left:5px;vertical-align:middle}
.t-c{background:#4c1d95;color:#ddd6fe}.t-t{background:#7f1d1d;color:#fecaca}.t-n{background:#1e3a8a;color:#bfdbfe}
.mu{color:var(--mu);font-size:12px}.empty{padding:40px;text-align:center;color:var(--mu)}
.caps{grid-template-columns:repeat(3,1fr)}@media(max-width:1000px){.caps{grid-template-columns:repeat(2,1fr)}}@media(max-width:640px){.caps{grid-template-columns:1fr}}
.cap{background:linear-gradient(180deg,#0e1833cc,#0a1124cc);border:1px solid var(--line);border-radius:16px;padding:20px;cursor:pointer;transition:.2s;position:relative;overflow:hidden}
.cap:hover{transform:translateY(-3px);border-color:#3b6bff;box-shadow:0 14px 44px #1d4ed833}
.cap .ic{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;background:linear-gradient(135deg,#1d3a9e,#102159);border:1px solid #2b47a0;margin-bottom:12px;box-shadow:0 0 18px #2563eb44}
.cap .ic svg{width:22px;height:22px;stroke:#9cc0ff;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.cap h4{margin:0 0 4px;font-size:16px}.cap p{margin:0 0 12px;color:var(--mu);font-size:13px}.cm{font-weight:700;color:#cfe0ff;font-size:13px}.more{position:absolute;right:18px;bottom:18px;color:var(--acc2);font-size:12px}
.eco{padding:10px 14px}.eco text{font-family:inherit}.flow{stroke-dasharray:5 6;animation:dash 1.2s linear infinite}
.banner{margin:50px 0 10px;padding:38px 24px;text-align:center;border-radius:20px;border:1px solid #2b47a0;background:radial-gradient(600px 200px at 50% 0,#2b55e066,transparent 70%),linear-gradient(180deg,#0c1a44,#071029);box-shadow:0 0 60px #1d4ed833}
.banner h3{margin:0 0 8px;font-size:clamp(22px,3vw,30px)}.banner p{margin:0 auto 20px;max-width:620px;color:var(--mu)}
footer{margin-top:30px;padding:18px 28px;border-top:1px solid #1b2a5266;text-align:center;color:var(--mu);font-size:12px}
#dr{position:fixed;top:0;right:0;height:100%;width:min(660px,100%);background:#080f22f2;backdrop-filter:blur(16px);border-left:1px solid var(--line);transform:translateX(105%);transition:.25s;z-index:30;overflow-y:auto;padding:22px}
#dr.open{transform:none;box-shadow:-24px 0 60px #000a}
#dr h2{font-size:17px;margin:8px 0 12px}#dr h4{margin:20px 0 6px;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--mu)}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 10px;font-size:13px}.kv div:nth-child(odd){color:var(--mu)}.kv div{word-break:break-all}
#dr ul{margin:0;padding-left:18px}#dr li{margin:4px 0}
.rel{font-size:12px;border-top:1px solid #16224a;padding:7px 0;color:var(--mu);word-break:break-all}
.x{float:right}#dr button{margin:4px 4px 0 0}
textarea{background:var(--panel2);color:var(--tx);border:1px solid var(--line);border-radius:10px;padding:8px;font:inherit}
.hl{color:var(--acc2);text-decoration:none;border-bottom:1px dotted var(--acc)}.hl:hover{color:#fff}
.st{font-size:11px;padding:2px 9px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.st-new{color:#93c5fd;border-color:#1e3a8a}.st-investigating{color:#fcd34d;border-color:#78350f}.st-resolved{color:#86efac;border-color:#14532d}.st-false_positive{color:var(--mu)}
.hk{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.hk div{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:8px 10px}
.hk b{display:block;font-size:20px}.hk small{color:var(--mu);font-size:10px;text-transform:uppercase}
[data-theme=light]{--ring:#e3e9f7;--nodebg:#fff;--hi-t:#b91c1c;--me-t:#b45309;--lo-t:#15803d;--bg:#f3f6fd;--panel:#fff;--panel2:#eef2fb;--line:#d5def2;--tx:#0f1b3d;--mu:#5a6a8f;--acc:#2f5fe0;--acc2:#2f5fe0}
[data-theme=light] body{background:radial-gradient(1000px 500px at 80% -10%,#bcd0ff88,transparent 60%),radial-gradient(800px 500px at -10% 30%,#d6e2ff88,transparent 60%),var(--bg)}
[data-theme=light] nav{background:#ffffffd9;border-color:var(--line)}[data-theme=light] .links a:hover{background:#e6edff;color:#0f1b3d}
[data-theme=light] .feed,[data-theme=light] .tagline,[data-theme=light] .btn,[data-theme=light] button,[data-theme=light] select,[data-theme=light] input{background:#fff;color:var(--tx)}
[data-theme=light] .feed.on{background:#dcfce7;color:#166534;border-color:#86efac}
[data-theme=light] .btn.primary{color:#fff;background:linear-gradient(135deg,#3b6bff,#1d4ed8)}
[data-theme=light] .kpi,[data-theme=light] .card,[data-theme=light] .cap,[data-theme=light] .tw{background:#ffffffe6;box-shadow:0 2px 14px #1d3a8a14}
[data-theme=light] th{background:#eef2fb}[data-theme=light] td{border-color:#e3e9f7}[data-theme=light] tbody tr:hover{background:#eef3ff}
[data-theme=light] .lst .b,[data-theme=light] .sc em{background:#e3e9f7}[data-theme=light] .chip{background:#eef2fb;color:#1e3a8a}[data-theme=light] .cm{color:#1e3a8a}
[data-theme=light] .cap .ic{background:linear-gradient(135deg,#dbe6ff,#c7d8ff);border-color:#b6c9ff}[data-theme=light] .cap .ic svg{stroke:#2f5fe0}
[data-theme=light] .banner{background:radial-gradient(600px 200px at 50% 0,#9db8ff88,transparent 70%),linear-gradient(180deg,#e6eeff,#d8e4ff);border-color:#b6c9ff}
[data-theme=light] #dr{background:#fffffff5}[data-theme=light] .rel{border-color:#e3e9f7}[data-theme=light] .hl:hover{color:#0f1b3d}
[data-theme=light] .pill.high{background:#fee2e2;color:#b91c1c;box-shadow:none}[data-theme=light] .pill.medium{background:#fef3c7;color:#92400e}[data-theme=light] .pill.low{background:#dcfce7;color:#166534}
[data-theme=light] .t-c{background:#ede9fe;color:#5b21b6}[data-theme=light] .t-t{background:#fee2e2;color:#b91c1c}[data-theme=light] .t-n{background:#dbeafe;color:#1e40af}
[data-theme=light] .st-new{color:#1d4ed8;border-color:#bfdbfe}[data-theme=light] .st-investigating{color:#92400e;border-color:#fcd34d}[data-theme=light] .st-resolved{color:#166534;border-color:#86efac}
@media print{nav,.cta,.hvis,.banner,#dr,.filters button,.links,footer{display:none!important}.hero{padding-top:8px;grid-template-columns:1fr}*{animation:none!important;backdrop-filter:none!important}.card,.kpi,tr{break-inside:avoid}}
#dr .dh{position:sticky;top:-22px;margin:-22px -22px 14px;padding:12px 22px;background:var(--panel);z-index:3;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);gap:10px}
#dr .dh .x{float:none}.nav{display:flex;align-items:center;gap:8px}
.evh{display:flex;gap:16px;align-items:center;margin-bottom:12px}.evh h2{margin:8px 0 4px}.verdict{color:var(--mu);font-size:13px}
.ringw svg{width:88px;height:88px;display:block}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:14px;flex-wrap:wrap}.tabs a{padding:8px 12px;color:var(--mu);text-decoration:none;border-bottom:2px solid transparent;font-size:13px}.tabs a.on{color:var(--tx);border-color:var(--acc)}.tabs a:hover{color:var(--tx)}
.wf{display:grid;grid-template-columns:minmax(150px,1.3fr) 2fr 44px;gap:10px;align-items:center;margin:7px 0;font-size:12.5px}
.wt{position:relative;height:10px;background:var(--panel2);border-radius:5px;display:block}.wt i{position:absolute;top:0;bottom:0;border-radius:5px;background:linear-gradient(90deg,#2563eb,#7fb0ff)}
.wt i.neg{background:var(--me)}.wt i.tot{background:linear-gradient(90deg,#22c55e,#f59e0b,#ef4444)}
.wf b{text-align:right}.wf b.neg{color:var(--me-t)}.wf.tot{border-top:1px solid var(--line);padding-top:9px;font-weight:700}
.cb{border:1px solid var(--line);border-radius:10px;margin:8px 0;overflow:hidden}.cbh{display:flex;justify-content:space-between;padding:4px 10px;background:var(--panel2);font-size:11px;color:var(--mu);text-transform:uppercase;letter-spacing:.6px}
.cb code,.ind code,.vd code{font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;word-break:break-all}.cb code{display:block;padding:8px 10px;white-space:pre-wrap}
.mrow{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:6px 0;font-size:13px}.steps{margin:0;padding-left:20px;font-size:13px}.steps li{margin:6px 0}
.ind{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:7px 0;border-top:1px solid var(--line);font-size:13px}.sm{padding:4px 10px;font-size:12px}
.pca{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
.pc{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:10px 0;background:var(--panel2)}.pch{display:flex;gap:10px;align-items:center;margin-bottom:6px}
.stp{font-size:11px;font-weight:700;padding:1px 9px;border-radius:999px}.stp.match{background:#450a0a;color:#fca5a5}.stp.clean{background:#052e16;color:#86efac}.stp.error{background:#451a03;color:#fcd34d}.stp.off,.stp.skipped{background:var(--panel);color:var(--mu);border:1px solid var(--line)}
.det{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--ring);margin:8px 0 4px}
.vd{border:1px solid var(--line);border-left:4px solid var(--mu);border-radius:14px;padding:14px 16px;margin:10px 0}.vd.hi{border-left-color:var(--hi)}.vd.lo{border-left-color:var(--lo)}
.vd small{display:block;color:var(--mu);font-size:10px;letter-spacing:.8px}.vdt{font-size:20px;font-weight:700;margin:4px 0}.vd.hi .vdt{color:var(--hi-t)}.vd.lo .vdt{color:var(--lo-t)}
.tih{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.hc{border:1px solid var(--line);border-radius:12px;padding:10px 12px;background:var(--panel2);font-size:12px}.hc b{font-size:13px}
.meter{height:6px;background:var(--panel);border-radius:3px;overflow:hidden;margin:3px 0 6px;border:1px solid var(--line)}.meter i{display:block;height:100%;background:var(--acc)}
@media(max-width:700px){.tih{grid-template-columns:1fr}}
.chain{position:relative;margin-left:8px;padding-left:18px;border-left:2px solid var(--line)}
.step{position:relative;margin:0 0 14px;font-size:13px}.step::before{content:"";position:absolute;left:-26px;top:5px;width:12px;height:12px;border-radius:50%;background:var(--c,var(--acc));box-shadow:0 0 10px var(--c,var(--acc))}.step.me{background:#4f8cff14;border-radius:10px;padding:6px 8px;margin-left:-8px}.step.me::before{left:-18px}
.toast{position:fixed;right:22px;bottom:22px;z-index:60;background:#0f1a3a;color:#fff;border:1px solid #2b47a0;border-radius:12px;padding:10px 16px;display:flex;gap:14px;align-items:center;box-shadow:0 10px 40px #000a}.toast a{color:#9cc0ff;cursor:pointer;font-weight:600}
.tlc{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px}.seg{display:inline-flex;border:1px solid var(--line);border-radius:999px;overflow:hidden}.seg button{border:0;border-radius:0;padding:4px 12px;font-size:12px;background:transparent;color:var(--mu)}.seg button.on{background:var(--acc);color:#fff}
#tl{position:relative}.tlt{position:absolute;pointer-events:none;z-index:5;min-width:200px;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 10px;font-size:12px;box-shadow:0 10px 30px #0008;display:none}.tlt b{display:block;margin-bottom:4px}
.sr{cursor:pointer;margin:0 0 12px;padding:8px;border-radius:10px}.sr:hover{background:var(--panel2)}.srh{display:flex;align-items:center;gap:10px;margin-bottom:6px;flex-wrap:wrap}.srh b{margin-left:auto}.srh small{color:var(--mu);font-weight:400}
.hd{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}.sbar{min-width:16px;display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--panel2)}.sbar i{display:block}.sbd{margin-top:5px}
.tt4{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:10px 0}.tt4 div{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:8px 10px}.tt4 b{display:block;font-size:20px}.tt4 small{color:var(--mu);font-size:10px;text-transform:uppercase}
.rule{border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:8px 0;background:var(--panel2);font-size:13px}.rule.off{opacity:.6}
.sw{position:relative;display:inline-block;width:36px;height:20px;flex:none}.sw input{opacity:0;width:0;height:0}.sw span{position:absolute;inset:0;background:var(--line);border-radius:20px;cursor:pointer;transition:.2s}.sw span::before{content:"";position:absolute;width:14px;height:14px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s}.sw input:checked+span{background:var(--acc)}.sw input:checked+span::before{transform:translateX(16px)}
.warn{border:1px solid #78350f;background:#451a0355;border-radius:10px;padding:10px 12px;margin:12px 0;font-size:13px}.rd{display:block;margin:6px 0;font-size:13px}
.noisy{display:flex;gap:10px;align-items:center;justify-content:space-between;padding:8px 0;border-top:1px solid var(--line);font-size:13px}
.spk{display:block;width:100%;height:26px;margin-top:6px}.dlt{font-size:11px}
[data-theme=light] .stp.match{background:#fee2e2;color:#b91c1c}[data-theme=light] .stp.clean{background:#dcfce7;color:#166534}[data-theme=light] .stp.error{background:#fef3c7;color:#92400e}
[data-theme=light] .toast{background:#0f1b3d}[data-theme=light] .warn{background:#fef3c7;border-color:#fcd34d}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body>
<nav><div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="#4f8cff" stroke-width="2" stroke-linejoin="round"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/></svg><span class="lt">SecureVision<span>SOC</span></span></div>
<div class="links"><a href="#top">Overview</a><a href="#alerts">Alerts</a><a href="#capsec">Capabilities</a><a href="#eco">Pipeline</a></div>
<span class="sp"></span><span id="feeds"></span>
<select id="hours"><option value="1">Last hour</option><option value="24" selected>Last 24 hours</option><option value="168">Last 7 days</option></select>
<button class="btn ghost" onclick="openTuning()">Tuning</button><button class="btn ghost" id="pause">Pause</button><button class="btn ghost" id="theme" onclick="toggleTheme()">Light</button></nav>
<header class="hero" id="top"><div>
<div class="tagline"><span class="new">LIVE</span><div class="live" id="live"><span class="dot"></span><span id="upd">connecting</span></div></div>
<h1>Detect, correlate and respond to threats <em>in real time</em></h1>
<p>Unified endpoint and network visibility across Wazuh, Suricata and Zeek, enriched with threat intelligence and transparent risk scoring.</p>
<div class="cta"><button class="btn primary" onclick="filt('severity','high')">View high-severity alerts</button><button class="btn ghost" onclick="openTi()">Test threat intel</button></div></div>
<div class="hvis"><div class="orb"><i class="r1"></i><i class="r2"></i><div class="oc"><small>Current posture</small><b id="posture">-</b></div></div></div></header>
<main>
<div class="grid kpis" id="kpis"></div>
<div class="grid row2"><div class="card"><h3>Alert timeline</h3><div id="tl"></div></div>
<div class="card"><h3>Events by source</h3><div id="donut"></div></div></div>
<div class="grid row3">
<div class="card"><h3>Top sources of medium+ alerts</h3><div class="lst" id="ips"></div></div>
<div class="card"><h3>Most active hosts</h3><div class="lst" id="hosts"></div></div>
<div class="card"><h3>MITRE ATT&amp;CK techniques</h3><div id="mitre"></div></div></div>
<section id="alerts"><div class="sh"><h2>Alert <em>queue</em></h2><p>Grouped, scored and correlated alerts. Click a row for evidence, the score breakdown and threat intelligence.</p></div>
<div class="filters">
<input id="q" placeholder="Search host, IP or description" style="min-width:250px">
<select id="source"><option value="">All sources</option><option>wazuh</option><option>suricata</option><option>zeek</option></select>
<select id="severity"><option value="">All severities</option><option>high</option><option>medium</option><option>low</option></select>
<select id="status"><option value="">All statuses</option><option value="open">Open (new + investigating)</option><option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select>
<label><input type="checkbox" id="corr"> Correlated only</label><label><input type="checkbox" id="ti"> Threat-intel matches only</label>
<span class="mu" id="cnt"></span><span class="sp"></span><button onclick="exportCsv()">Export CSV</button><button onclick="window.print()">Print / PDF</button></div>
<div class="tw"><table><thead><tr><th>Severity</th><th>Last seen</th><th>Source</th><th>Host</th><th>Source IP</th><th>Alert</th><th>Risk</th><th>Status</th><th>MITRE</th></tr></thead>
<tbody id="rows"></tbody></table></div></section>
<section id="capsec"><div class="sh centered"><h2>Detection <em>capabilities</em></h2><p>Every layer of the lab, with live numbers. Click a card to jump to its data.</p></div><div class="grid caps" id="caps"></div></section>
<section id="eco"><div class="sh centered"><h2>Data <em>pipeline</em></h2><p>Sensors feed the engine, which correlates, scores and enriches every event.</p></div><div class="card eco" id="ecosvg"></div></section>
<div class="banner"><h3>Validate your <em>detections</em></h3><p>Run a repeatable test, such as an Nmap scan, failed SSH logins or a test file hash, and watch alerts, correlation and threat intelligence respond above.</p><button class="btn primary" onclick="openTi()">Test an indicator</button></div>
</main>
<footer>SecureVisionSOC &middot; isolated lab &middot; Wazuh &middot; Suricata &middot; Zeek &middot; ThreatFox &middot; VirusTotal</footer>
<aside id="dr"></aside>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COL={high:"#ef4444",medium:"#f59e0b",low:"#22c55e"},SC={wazuh:"#3b82f6",suricata:"#a855f7",zeek:"#14b8a6"};
const ago=t=>{const s=Date.now()/1000-t;return s<60?"just now":s<3600?Math.floor(s/60)+" min ago":s<86400?Math.floor(s/3600)+" h ago":Math.floor(s/86400)+" d ago"};
const abs=t=>new Date(t*1000).toLocaleString();
const mlink=m=>`<a class="chip" target="_blank" rel="noopener" href="https://attack.mitre.org/techniques/${esc(m).replace(".","/")}/">${esc(m)}</a>`;
const tiLink=t=>{if(!t.i)return"";const v=encodeURIComponent(t.i);const u=t.p==="VirusTotal"?`https://www.virustotal.com/gui/${t.k==="hash"?"file":"ip-address"}/${v}`:t.p==="ThreatFox"?`https://threatfox.abuse.ch/browse.php?search=ioc%3A${v}`:"";return u?` <a class="chip" target="_blank" rel="noopener" href="${u}">View on ${esc(t.p)} &#8599;</a>`:""};
let paused=false;
const spark=(a,c)=>{const mx=Math.max(1,...a),w=100,h=26,p=a.map((v,i)=>`${(i/(a.length-1)*w).toFixed(1)},${(h-2-v/mx*(h-4)).toFixed(1)}`).join(" ");return `<svg class="spk" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline points="${p}" fill="none" stroke="${c}" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`};
function kpis(k,o){const tl=o.timeline,S=f=>tl.map(f),pt=o.prev_total||0,dl=pt>0?Math.round((k.total-pt)/pt*100):null;
const c=[["Total events",k.total,"#4f8cff",S(b=>b.high+b.medium+b.low)],["High",k.high,COL.high,S(b=>b.high)],["Medium",k.medium,COL.medium,S(b=>b.medium)],["Low",k.low,COL.low,S(b=>b.low)],["Correlated",k.correlated,"#a855f7",S(b=>b.corr)],["Threat-intel hits",k.ti,"#ef4444",S(b=>b.ti)]];
$("kpis").innerHTML=c.map(([l,v,col,a],i)=>`<div class="kpi" style="--c:${col}"><small>${l}</small><b>${v}</b>${i===0&&dl!==null?`<span class="dlt" style="color:${dl>=0?"var(--hi-t)":"var(--lo-t)"}">${dl>=0?"+":""}${dl}% vs previous period</span>`:""}${spark(a,col)}</div>`).join("")}
function tlSvg(tl){const mx=Math.max(1,...tl.map(b=>b.high+b.medium+b.low));let s='<svg viewBox="0 0 600 160" width="100%"><line x1="0" y1="130" x2="600" y2="130" style="stroke:var(--line)"/>';
tl.forEach((b,i)=>{let y=130;for(const k of ["low","medium","high"]){const h=b[k]/mx*115;if(h>0){y-=h;s+=`<rect x="${i*25+2}" y="${y}" width="21" height="${h}" rx="2" fill="${COL[k]}"><title>${abs(b.t)}: ${b[k]} ${k}</title></rect>`}}});
s+=`<text x="2" y="150" fill="#8b9bbd" font-size="10">${new Date(tl[0].t*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}</text><text x="598" y="150" fill="#8b9bbd" font-size="10" text-anchor="end">now</text></svg>`;
s+='<div class="mu" style="text-align:center;margin-top:6px;font-size:13px"><span style="color:#ef4444">&#9632;</span> high &nbsp;<span style="color:#f59e0b">&#9632;</span> medium &nbsp;<span style="color:#22c55e">&#9632;</span> low</div>';return s}
let TLD=null,tRange=null,tlMode="sev",tlScale="lin",drag=null;
const TG={W:640,L:38,R:6},MK={brute:["Brute force detected","#f59e0b"],ti:["Threat-intel hit","#a855f7"],chain:["Correlated chain","#3b82f6"]};
const fmtT=(t,h)=>h<=24?new Date(t*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}):new Date(t*1000).toLocaleDateString([],{month:"short",day:"numeric"});
function timeline(o){TLD=o;drawTl()}
function tlSet(k,v){if(k==="mode")tlMode=v;else tlScale=v;drawTl()}
function clearRange(){tRange=null;drawTl();refresh()}
function drawTl(){const o=TLD;if(!o)return;const tl=o.timeline,n=tl.length,W=TG.W,H=216,L=TG.L,R=TG.R,T=16,B=26,pw=W-L-R,ph=H-T-B,bw=pw/n;
const keys=tlMode==="sev"?["low","medium","high"]:["zeek","suricata","wazuh"],cl=tlMode==="sev"?COL:SC,gv=(b,k)=>tlMode==="sev"?b[k]:(b.src[k]||0);
const tot=tl.map(b=>b.high+b.medium+b.low),prev=o.prev_series||[],mx=Math.max(1,...tot,...prev),f=v=>tlScale==="sqrt"?Math.sqrt(v/mx):v/mx;
let s=`<svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block;user-select:none">`;
[0,.25,.5,.75,1].forEach(p=>{const y=T+ph-p*ph,val=tlScale==="sqrt"?mx*p*p:mx*p;s+=`<line x1="${L}" y1="${y}" x2="${W-R}" y2="${y}" style="stroke:var(--line)" stroke-dasharray="${p?"2 4":"0"}"/><text x="${L-6}" y="${y+3}" text-anchor="end" fill="#8fa0c4" font-size="10">${val<10?Math.round(val*10)/10:Math.round(val)}</text>`});
tl.forEach((b,i)=>{const t=tot[i];if(!t)return;const ht=f(t)*ph;let y=T+ph;keys.forEach(k=>{const v=gv(b,k);if(!v)return;const h=ht*v/t;y-=h;s+=`<rect x="${L+i*bw+1}" y="${y}" width="${Math.max(1,bw-2)}" height="${h}" fill="${cl[k]}" rx="1.5"/>`})});
if(prev.some(v=>v>0))s+=`<polyline fill="none" style="stroke:var(--mu)" stroke-width="1.4" stroke-dasharray="4 3" points="${prev.map((v,i)=>`${(L+(i+.5)*bw).toFixed(1)},${(T+ph-f(v)*ph).toFixed(1)}`).join(" ")}"><title>Previous period</title></polyline>`;
let sa=-1,sb=-1;if(tRange)tl.forEach((b,i)=>{if(b.t+o.bucket>tRange[0]&&b.t<tRange[1]){if(sa<0)sa=i;sb=i}});
s+=`<rect id="tlsel" x="${L+Math.max(sa,0)*bw}" y="${T}" width="${sa<0?0:(sb-sa+1)*bw}" height="${ph}" fill="#4f8cff" fill-opacity=".18" stroke="#4f8cff" stroke-opacity=".6" pointer-events="none"/>`;
tl.forEach((b,i)=>{s+=`<rect x="${L+i*bw}" y="${T}" width="${bw}" height="${ph}" fill="transparent" style="cursor:crosshair" onmouseenter="tlShow(${i})" onmousemove="tlMove(event)" onmouseleave="tlHide()" onmousedown="tlDown(${i},event)" onmouseup="tlUp(${i})"/>`});
(o.markers||[]).forEach(m=>{const x=L+(m.i+.5)*bw,c=MK[m.type][1];s+=`<line x1="${x}" y1="${T}" x2="${x}" y2="${T+ph}" stroke="${c}" stroke-opacity=".55" stroke-dasharray="3 3" pointer-events="none"/><circle cx="${x}" cy="${T-3}" r="5" fill="${c}" style="filter:drop-shadow(0 0 4px ${c});cursor:pointer" onclick="openEv(${m.id})"><title>${esc(MK[m.type][0])}: ${esc(m.title)}</title></circle>`});
[0,.25,.5,.75,1].forEach(p=>{s+=`<text x="${L+p*pw}" y="${H-8}" fill="#8fa0c4" font-size="10" text-anchor="${p===0?"start":p===1?"end":"middle"}">${p===1?"now":fmtT(tl[0].t+p*n*o.bucket,o.hours)}</text>`});
const cur=tot.reduce((a,b)=>a+b,0),pt=o.prev_total||0,cmp=pt>0?`${cur>=pt?"+":""}${Math.round((cur-pt)/pt*100)}% vs previous period`:"",types=[...new Set((o.markers||[]).map(m=>m.type))];
const ctl=`<div class="tlc"><div class="seg"><button class="${tlMode==="sev"?"on":""}" onclick="tlSet('mode','sev')">Severity</button><button class="${tlMode==="src"?"on":""}" onclick="tlSet('mode','src')">Source</button></div><div class="seg"><button class="${tlScale==="lin"?"on":""}" onclick="tlSet('scale','lin')">Linear</button><button class="${tlScale==="sqrt"?"on":""}" onclick="tlSet('scale','sqrt')" title="Square-root scale: small activity stays visible next to a big spike">Sqrt</button></div>${cmp?`<b class="dlt" style="color:${cur>=pt?"var(--hi-t)":"var(--lo-t)"}">${cmp}</b>`:""}${tRange?`<button class="chip" onclick="clearRange()">Time filter: ${fmtT(tRange[0],o.hours)} to ${fmtT(tRange[1],o.hours)} &#10005;</button>`:""}</div>`;
const leg=`<div class="mu" style="text-align:center;margin-top:4px">${keys.map(k=>`<span style="color:${cl[k]}">&#9632;</span> ${k} &nbsp;`).join("")}${prev.some(v=>v>0)?"<span>- - previous period</span> &nbsp;":""}${types.map(t=>`<span style="color:${MK[t][1]}">&#9679;</span> ${MK[t][0]} &nbsp;`).join("")}<br>Hover for details, click a bar or drag across the chart to filter the alert table.</div>`;
$("tl").innerHTML=ctl+s+"</svg>"+leg+'<div id="tlt" class="tlt"></div>'}
function tlShow(i){if(drag){drag.b=i;const a=Math.min(drag.a,i),b=Math.max(drag.a,i),bw=(TG.W-TG.L-TG.R)/TLD.timeline.length,r=$("tlsel");if(r){r.setAttribute("x",TG.L+a*bw);r.setAttribute("width",(b-a+1)*bw)}}
const o=TLD,b=o.timeline[i],t=$("tlt");if(!t)return;const tt=b.high+b.medium+b.low;
t.innerHTML=`<b>${fmtT(b.t,o.hours)} to ${fmtT(b.t+o.bucket,o.hours)}</b>${tt?`<div>${tt} events</div><div><span style="color:var(--hi)">&#9632;</span> ${b.high} high &nbsp;<span style="color:var(--me)">&#9632;</span> ${b.medium} medium &nbsp;<span style="color:var(--lo)">&#9632;</span> ${b.low} low</div><div class="mu">${Object.entries(b.src).map(([k,v])=>k+" "+v).join(" \u00b7 ")}</div>${b.top?`<div style="margin-top:4px">Top: ${esc(b.top.desc)} <span class="mu">(score ${b.top.score})</span></div>`:""}`:'<div class="mu">No events</div>'}`;t.style.display="block"}
function tlMove(e){const t=$("tlt"),r=$("tl").getBoundingClientRect();if(!t)return;let x=e.clientX-r.left+14;if(x>r.width-215)x=e.clientX-r.left-225;t.style.left=Math.max(0,x)+"px";t.style.top=(e.clientY-r.top+14)+"px"}
function tlHide(){const t=$("tlt");if(t)t.style.display="none"}
function tlDown(i,e){drag={a:i,b:i};e.preventDefault()}
function tlUp(i){if(!drag)return;const a=Math.min(drag.a,i),b=Math.max(drag.a,i),o=TLD;drag=null;tRange=[o.timeline[a].t,o.timeline[b].t+o.bucket];drawTl();refresh();$("alerts").scrollIntoView({behavior:"smooth"})}
document.addEventListener("mouseup",()=>{if(drag){drag=null;drawTl()}});
const agoS=s=>s<60?Math.round(s)+"s ago":s<3600?Math.floor(s/60)+" min ago":s<86400?Math.floor(s/3600)+" h ago":Math.floor(s/86400)+" d ago";
function srcPanel(o){const S=["wazuh","suricata","zeek"],mx=Math.max(1,...S.map(s=>o.sources[s]||0)),all=S.reduce((a,s)=>a+(o.sources[s]||0),0)||1,now=Date.now()/1000;
$("donut").innerHTML=S.map(s=>{const v=o.sources[s]||0,sv=o.srcsev[s]||{high:0,medium:0,low:0},h=o.health[s]||{},age=h.last_t?now-h.last_t:null,dot=age===null?"#64748b":age<120?"#22c55e":age<600?"#f59e0b":"#ef4444";
return `<div class="sr" onclick="filt('source','${s}')" title="${sv.high} high, ${sv.medium} medium, ${sv.low} low. Click to filter the alert table."><div class="srh"><span class="src ${s}">${s}</span><span class="mu"><i class="hd" style="background:${dot}"></i>${age===null?"no events yet":"last event "+agoS(age)+" \u00b7 "+(h.epm||0).toFixed(1)+"/min"}</span><b>${v} <small>(${Math.round(v/all*100)}%)</small></b></div>
<div class="sbar" style="width:${v?Math.max(v/mx*100,3):3}%"><i style="flex:${sv.high};background:var(--hi)"></i><i style="flex:${sv.medium};background:var(--me)"></i><i style="flex:${sv.low};background:var(--lo)"></i></div>
<div class="sbd">${(o.breakdown[s]||[]).slice(0,3).map(([l,c])=>`<span class="chip">${esc(l)} ${c}</span>`).join("")}</div></div>`}).join("")+'<div class="mu">Bars show high, medium and low alerts. The dot shows sensor health: green under 2 min, amber under 10 min, red when silent longer (Suricata only reports alerts, so quiet can be normal).</div>'}
function donut(src){const t=Object.values(src).reduce((a,b)=>a+b,0);let off=0,s='<svg viewBox="0 0 120 120" width="230"><circle cx="60" cy="60" r="40" fill="none" style="stroke:var(--ring)" stroke-width="16"/>';
for(const [k,v] of Object.entries(src)){const l=v/t*251.3;s+=`<circle cx="60" cy="60" r="40" fill="none" stroke="${SC[k]}" stroke-width="16" stroke-dasharray="${l} ${251.3-l}" stroke-dashoffset="${-off}" transform="rotate(-90 60 60)"/>`;off+=l}
s+=`<text x="60" y="65" text-anchor="middle" fill="currentColor" font-size="20" font-weight="700">${t}</text></svg>`;
$("donut").innerHTML=`<div style="display:flex;align-items:center;justify-content:center;gap:26px;flex-wrap:wrap;font-size:15px">${s}<div>${Object.entries(src).map(([k,v])=>`<div><span style="color:${SC[k]}">&#9632;</span> ${k} <b>${v}</b></div>`).join("")||'<span class="mu">no data</span>'}</div></div>`}
const bars=(id,a,cl)=>{const m=Math.max(1,...a.map(x=>x[1]));$(id).innerHTML=a.map(([n,c])=>`<div><span>${cl?`<a href="#" class="hl" data-h="${esc(n)}" onclick="openHost(this.dataset.h);return false">${esc(n)}</a>`:esc(n)}</span><span>${c}</span><span class="b"><i style="width:${c/m*100}%"></i></span></div>`).join("")||'<span class="mu">no data</span>'};
function feeds(f,qn){const L=[["Local IOC list ("+f.local+")",true,"#","openIoc();return false"],["ThreatFox",f.threatfox,"#","openTi();return false"],["VirusTotal",f.virustotal,"#","openTi();return false"]];
$("feeds").innerHTML=L.map(([n,on,h,oc])=>`<a class="feed ${on?"on":""}" href="${h}" ${oc?`onclick="${oc}"`:'target="_blank" rel="noopener"'} title="${on?"Click for status and test":"Not configured: click for details"}">${n}${on?"":" (off)"}</a>`).join(" ")+(qn?` <span class="feed">${qn} lookups queued</span>`:"")}
async function openIoc(){const l=await fetch("/api/iocs").then(r=>r.json());
$("dr").innerHTML=`<button class="x" onclick="$('dr').classList.remove('open')">Close</button><h2>Local IOC list</h2>
<p class="mu">Any IP, domain or SHA256 listed here is tagged THREAT INTEL (+30 risk) on new events.</p>
<div style="display:flex;gap:8px"><input id="ni" placeholder="IP, domain or SHA256" style="flex:1"><button onclick="addIoc()">Add</button></div><div id="iocmsg" class="mu"></div>
<h4>Entries (${l.length})</h4>${l.map(i=>`<div class="rel" style="display:flex;justify-content:space-between;gap:8px"><span>${esc(i)}</span><a href="#" class="chip" data-i="${esc(i)}" onclick="rmIoc(this.dataset.i);return false">remove</a></div>`).join("")||'<span class="mu">The list is empty.</span>'}`;
$("dr").classList.add("open")}
async function addIoc(){const r=await fetch("/api/iocs/add",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({indicator:$("ni").value})});
if(!r.ok){const d=await r.json();$("iocmsg").textContent=d.detail||"error";return}openIoc();refresh()}
async function rmIoc(v){await fetch("/api/iocs/remove",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({indicator:v})});openIoc();refresh()}
function risk(s,sv){return `<div class="sc"><b>${s}</b><em><i style="width:${s}%;background:${COL[sv]}"></i></em></div>`}
function rows(a){curList=a.map(e=>e.id);$("cnt").textContent=a.length+" grouped alerts \u00b7 "+a.filter(e=>e.status==="new"||e.status==="investigating").length+" open"+(tRange?" \u00b7 time filter on":"");
$("rows").innerHTML=a.map(e=>`<tr onclick="openEv(${e.id})"><td><span class="pill ${e.severity}">${e.severity}</span></td>
<td title="${abs(e.t)}">${ago(e.t)}</td><td><span class="src ${e.source}">${e.source}</span></td><td><a href="#" class="hl" data-h="${esc(e.host)}" onclick="openHost(this.dataset.h);event.stopPropagation();return false">${esc(e.host)}</a></td><td>${esc(e.src_ip||"-")}</td>
<td>${esc(e.desc)}${e.count>1?` <span class="tag t-n">&times;${e.count}</span>`:""}${e.correlated?'<span class="tag t-c">CORRELATED</span>':""}${e.ti.length?'<span class="tag t-t">THREAT INTEL</span>':""}
${e.extra.file?`<div class="mu">${esc(e.extra.file)}</div>`:""}</td><td>${risk(e.score,e.severity)}</td><td>${stPill(e)}</td><td>${e.mitre.map(mlink).join("")}</td></tr>`).join("")||'<tr><td colspan="9" class="empty">No alerts match the current filters.</td></tr>'}
async function refresh(){if(paused||drag)return;
const h=$("hours").value,q=fparams();
try{const [o,a]=await Promise.all([fetch("/api/overview?hours="+h).then(r=>r.json()),fetch("/api/alerts?"+q).then(r=>r.json())]);
kpis(o.kpi,o);timeline(o);srcPanel(o);bars("ips",o.top_ips);bars("hosts",o.top_hosts,true);feeds(o.feeds,o.ti_queue);
$("mitre").innerHTML=o.mitre.map(([m,c])=>mlink(m).replace("</a>",` &times;${c}</a>`)).join("")||'<span class="mu">none</span>';
rows(a);extras(o);$("upd").textContent="live \u00b7 updated "+new Date().toLocaleTimeString()}catch(e){$("upd").textContent="connection lost"}}
const MT={"T1046":["Network Service Discovery","Discovery"],"T1110":["Brute Force","Credential Access"],"T1110.001":["Password Guessing","Credential Access"],"T1110.003":["Password Spraying","Credential Access"],"T1078":["Valid Accounts","Initial Access"],"T1078.003":["Local Accounts","Persistence"],"T1021":["Remote Services","Lateral Movement"],"T1021.001":["Remote Desktop Protocol","Lateral Movement"],"T1021.004":["SSH","Lateral Movement"],"T1105":["Ingress Tool Transfer","Command and Control"],"T1059":["Command and Scripting Interpreter","Execution"],"T1059.001":["PowerShell","Execution"],"T1059.003":["Windows Command Shell","Execution"],"T1204":["User Execution","Execution"],"T1112":["Modify Registry","Defense Evasion"],"T1070":["Indicator Removal","Defense Evasion"],"T1070.004":["File Deletion","Defense Evasion"],"T1565":["Data Manipulation","Impact"],"T1565.001":["Stored Data Manipulation","Impact"],"T1485":["Data Destruction","Impact"],"T1574":["Hijack Execution Flow","Persistence"],"T1574.001":["DLL Search Order Hijacking","Persistence"],"T1574.002":["DLL Side-Loading","Persistence"],"T1087":["Account Discovery","Discovery"],"T1570":["Lateral Tool Transfer","Lateral Movement"],"T1547":["Boot or Logon Autostart Execution","Persistence"],"T1547.001":["Registry Run Keys / Startup Folder","Persistence"],"T1053":["Scheduled Task/Job","Persistence"],"T1003":["OS Credential Dumping","Credential Access"],"T1055":["Process Injection","Defense Evasion"],"T1071":["Application Layer Protocol","Command and Control"],"T1190":["Exploit Public-Facing Application","Initial Access"],"T1136":["Create Account","Persistence"],"T1548":["Abuse Elevation Control Mechanism","Privilege Escalation"],"T1027":["Obfuscated Files or Information","Defense Evasion"],"T1036":["Masquerading","Defense Evasion"]};
const mname=m=>MT[m]||MT[String(m).split(".")[0]]||["",""];
const mrow=m=>{const [n,t]=mname(m);return `<div class="mrow">${mlink(m)}${n?` <b>${esc(n)}</b> <span class="mu">${esc(t)}</span>`:""}</div>`};
const bn=p=>String(p||"").split("\\").pop(),JSONH={"Content-Type":"application/json"};
const infoHtml=i=>i&&i.length?`<div class="kv" style="margin:6px 0 12px;grid-template-columns:135px 1fr">${i.map(([k,v])=>`<div>${esc(k)}</div><div>${esc(v)}</div>`).join("")}</div>`:"";
const repLink=(u,p)=>u?` <a class="chip" target="_blank" rel="noopener" href="${esc(u)}">View full report on ${esc(p)} &#8599;</a>`:"";
const isPub=v=>{const m=/^(\d+)\.(\d+)\.\d+\.\d+$/.exec(v);if(!m)return v.includes(":")?!/^(fe80|fc|fd|::1|ff)/i.test(v):false;const a=+m[1],b=+m[2];return!(a===10||a===127||a===0||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===169&&b===254)||a>=224||(a===100&&b>=64&&b<=127))};
function closeDr(){$("dr").classList.remove("open")}
function cp(v){try{if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(v);else{const t=document.createElement("textarea");t.value=v;document.body.appendChild(t);t.select();document.execCommand("copy");t.remove()}}catch(e){}toast("Copied to clipboard")}
function toast(m,undo){const d=document.createElement("div");d.className="toast";d.innerHTML=`<span>${esc(m)}</span>`;if(undo){const a=document.createElement("a");a.textContent="Undo";a.onclick=()=>{d.remove();undo()};d.appendChild(a)}document.body.appendChild(d);setTimeout(()=>d.remove(),undo?9000:2600)}
async function addBlock(v){const r=await fetch("/api/iocs/add",{method:"POST",headers:JSONH,body:JSON.stringify({indicator:v})});toast(r.ok?"Added to your blocklist":"Could not add this value");if(r.ok)refresh()}
const hostLink=h=>`<a href="#" class="hl" data-h="${esc(h)}" onclick="openHost(this.dataset.h);return false">${esc(h)}</a>`;
let EV=null,curList=[],curIdx=-1,curTab="ov";
const ring=(s,sv)=>`<div class="ringw"><svg viewBox="0 0 90 90"><circle cx="45" cy="45" r="36" fill="none" style="stroke:var(--ring)" stroke-width="9"/><circle cx="45" cy="45" r="36" fill="none" stroke="${COL[sv]}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${(s/100*226.2).toFixed(1)} 226.2" transform="rotate(-90 45 45)" style="filter:drop-shadow(0 0 6px ${COL[sv]})"/><text x="45" y="51" text-anchor="middle" font-size="22" font-weight="700" fill="currentColor">${s}</text></svg></div>`;
function verdict(e){const lv={high:"High risk",medium:"Medium risk",low:"Low risk"}[e.severity],P=(e.parts||[]).slice(1).filter(p=>p[1]>0).sort((a,b)=>b[1]-a[1]).slice(0,2).map(p=>p[0]);
return P.length?`${lv}. Main factors: ${P.join("; ")}.`:`${lv}. Base severity only: no correlation or threat-intel boost.`}
function waterfall(e){const P=e.parts&&e.parts.length?e.parts:[["Base severity",e.score]];let cum=0,rows="";
P.forEach(([l,dl])=>{const a=cum,b=cum+dl,lo=Math.max(0,Math.min(a,b)),hi=Math.min(100,Math.max(a,b));cum=b;rows+=`<div class="wf"><span>${esc(l)}</span><span class="wt"><i class="${dl<0?"neg":""}" style="left:${lo}%;width:${Math.max(1.5,hi-lo)}%"></i></span><b class="${dl<0?"neg":""}">${dl>0&&rows?"+":""}${dl}</b></div>`});
return `<h4>How the score was built</h4>${rows}<div class="wf tot"><span>Total risk score</span><span class="wt"><i class="tot" style="left:0;width:${e.score}%"></i></span><b>${e.score}</b></div>`}
function nextSteps(e){const d=(e.desc||"").toLowerCase(),m=e.mitre.join(" ");
if(e.source==="suricata"&&d.includes("et info"))return["Informational rule: usually normal lab traffic.","If it repeats and is expected, suppress it (Overview tab)."];
if(/T1078/.test(m)&&/success/.test(d))return["Treat the account as possibly compromised: confirm the login with its owner.","Review the session: commands run and files changed (Linux: last, auth.log).","Reset the password, rotate keys and block the source IP.","Open the Timeline tab to see the scan and failed logins that led here."];
if(/T1110/.test(m)||/authentication|login/.test(d))return["Review /var/log/auth.log (Linux) or Windows Event ID 4625 for the targeted accounts.","Check whether the same IP also scanned or tried other hosts (Evidence tab, Filter alerts).","If any login succeeded afterwards, treat the account as compromised.","Block the source IP, or enable fail2ban or account lockout."];
if(/T1046/.test(m)||/scan/.test(d))return["Confirm the scanning host is authorized (for example your Kali VM).","Check which ports were probed in the Zeek or Suricata events.","Monitor for logins or exploit attempts from the same IP afterwards."];
if(/dropped|T1105/.test(d+m))return["Identify the file and its parent process (Evidence tab).","Look up its SHA256 in the Threat intel tab if one is present.","Check whether it was executed afterwards (Sysmon Event ID 1).","Quarantine the file if the writer is not a trusted installer."];
if(/T1059|command prompt|powershell|script/.test(d+m))return["Read the command line for encoded text, downloads or unusual parent processes.","Compare with scripts you expect on this host.","Look for network connections from the same process."];
if(e.source==="zeek")return["Look for the same source IP touching many ports (a scan) in the alert queue.","Compare with Suricata alerts at the same time."];
return["Review the evidence and the related events.","Set a status and add a note with your conclusion."]}
const codeBox=(l,v)=>`<div class="cb"><div class="cbh"><span>${esc(l)}</span><a href="#" class="hl" data-v="${esc(v)}" onclick="cp(this.dataset.v);return false">Copy</a></div><code>${esc(v)}</code></div>`;
function inds(e){const x=e.extra||{},o=[];if(e.src_ip)o.push([e.src_ip,"ip","Source IP"]);if(e.dest_ip&&e.dest_ip!==e.src_ip)o.push([e.dest_ip,"ip","Destination IP"]);if(x.dst_ip)o.push([x.dst_ip,"ip","Remote IP"]);if(x.sha256)o.push([x.sha256,"hash","SHA256"]);return o}
const indRow=([v,k,l])=>`<div class="ind"><span class="mu" style="min-width:92px">${l}</span><code>${esc(v)}</code><a href="#" class="chip" data-v="${esc(v)}" onclick="cp(this.dataset.v);return false">Copy</a><a href="#" class="chip" data-v="${esc(v)}" onclick="addBlock(this.dataset.v);return false">Blocklist</a>${k==="ip"?`<a href="#" class="chip" data-v="${esc(v)}" onclick="filtIp(this.dataset.v);return false">Filter alerts</a>`:""}<a href="#" class="chip" data-v="${esc(v)}" onclick="goLookup(this.dataset.v);return false">Look up</a></div>`;
function filtIp(v){closeDr();["source","severity","status"].forEach(i=>$(i).value="");$("corr").checked=false;$("ti").checked=false;$("q").value=v;refresh();$("alerts").scrollIntoView({behavior:"smooth"})}
function goLookup(v){curTab="ti";renderEv();tiRun(v,"tirun")}
function paneOv(e){return `<div class="kv"><div>Host</div><div>${hostLink(e.host)}</div><div>Source IP</div><div>${esc(e.src_ip||"-")}</div><div>Event time</div><div>${abs(e.t)}</div><div>Occurrences</div><div>${e.related.length>=15?"15+":e.related.length} stored</div></div>
${waterfall(e)}<h4>MITRE ATT&amp;CK</h4>${e.mitre.map(mrow).join("")||'<span class="mu">No technique mapped to this alert.</span>'}
<h4>Suggested next steps</h4><ol class="steps">${nextSteps(e).map(s=>`<li>${esc(s)}</li>`).join("")}</ol>
<div class="pca" style="margin-top:16px"><button onclick="openSup(${e.id},'ev')">Suppress this alert...</button></div>`}
function paneEv(e){const x=e.extra||{},lb={process:"Process",file:"File",cmd:"Command line",parent:"Parent process",user:"User",category:"Category",proto:"Protocol",port:"Port",service:"Service"};
const boxes=["process","file","cmd","parent"].filter(k=>x[k]).map(k=>codeBox(lb[k],x[k])).join(""),small=["user","category","proto","port","service"].filter(k=>x[k]!==undefined&&x[k]!==null&&x[k]!=="").map(k=>`<div>${lb[k]}</div><div>${esc(x[k])}</div>`).join(""),I=inds(e);
return `<h4>Indicators</h4>${I.map(indRow).join("")||'<span class="mu">No IPs or hashes in this event.</span>'}
<h4>Evidence</h4>${boxes}${small?`<div class="kv">${small}</div>`:""}${!boxes&&!small?'<span class="mu">No extra fields were captured for this event.</span>':""}
<h4>Event details</h4><div class="kv"><div>Host</div><div>${hostLink(e.host)}</div><div>Source IP</div><div>${esc(e.src_ip||"-")}</div><div>Destination IP</div><div>${esc(e.dest_ip||"-")}</div><div>Event time</div><div>${abs(e.t)}</div><div>Correlated</div><div>${e.correlated?"Yes":"No"}</div></div>
<h4>Recent occurrences (${e.related.length})</h4>${e.related.map(r=>`<div class="rel">${abs(r.t)} &middot; score ${r.score}${r.extra.file?" &middot; "+esc(r.extra.file):""}${r.extra.process?" &middot; by "+esc(r.extra.process):""}</div>`).join("")}`}
const STL={match:"Match",clean:"Clean",error:"Error",off:"Off",skipped:"Skipped"};
function detBar(s){if(!s||!s.total)return"";const m=s.bad/s.total*100,u=s.sus/s.total*100;return `<div class="det"><i style="display:block;width:${m}%;background:var(--hi)"></i><i style="display:block;width:${u}%;background:var(--me)"></i></div><div class="mu">${s.bad} malicious &middot; ${s.sus} suspicious &middot; ${s.total-s.bad-s.sus} clean or undetected, of ${s.total} engines</div>`}
const chips=(i,n)=>(i||[]).slice(0,n).map(([k,v])=>`<span class="chip">${esc(k)}: ${esc(v)}</span>`).join("");
function provCard(r){const st=r.status||"match";return `<div class="pc"><div class="pch"><b>${esc(r.p)}</b><span class="stp ${st}">${STL[st]||st}</span>${r.t?`<span class="mu">checked ${ago(r.t)}</span>`:""}</div>
<div class="mu">${esc(r.detail||"")}</div>${detBar(r.stats)}<div>${chips(r.info,4)}</div>${r.info&&r.info.length>4?`<details><summary class="mu">All details</summary>${infoHtml(r.info)}</details>`:""}
<div class="pca">${r.url?repLink(r.url,r.p):""}${r.i?`<a href="#" class="chip" data-v="${esc(r.i)}" onclick="tiRun(this.dataset.v,'tirun');return false">Re-check now</a>`:""}</div></div>`}
function tiResultsHtml(d){const rs=d.results||[],m=rs.filter(r=>r.status==="match"),ok=rs.some(r=>r.status==="clean"),c=m.length?"hi":ok?"lo":"mu",t=m.length?"Flagged":ok?"No detections":"Not checked",
sub=m.length?m.map(r=>r.p).join(" + ")+" reported this indicator.":ok?"The checked sources have no malicious record. That is not proof of safety.":"No online source could answer: keys are off, the IP is private, or a lookup failed.";
return `<div class="vd ${c}"><small>${d.kind==="hash"?"FILE HASH":"IP ADDRESS"}</small><code>${esc(d.indicator||"")}</code><div class="vdt">${t}</div><div class="mu">${sub}</div><div class="pca"><a href="#" class="chip" data-v="${esc(d.indicator||"")}" onclick="cp(this.dataset.v);return false">Copy</a><a href="#" class="chip" data-v="${esc(d.indicator||"")}" onclick="addBlock(this.dataset.v);return false">Add to blocklist</a></div></div>${rs.map(provCard).join("")}`}
async function tiRun(v,target){$(target).innerHTML='<span class="mu">Checking '+esc(v)+'...</span>';const r=await fetch("/api/ti/test",{method:"POST",headers:JSONH,body:JSON.stringify({indicator:v})});const d=await r.json();$(target).innerHTML=r.ok?tiResultsHtml(d):`<span class="mu">${esc(d.detail||"error")}</span>`}
function paneTi(e){const T=e.ti||[],I=inds(e).filter(i=>i[1]==="hash"||isPub(i[0]));
return `${T.length?`<div class="vd hi"><small>THREAT INTELLIGENCE</small><div class="vdt">${T.length} source${T.length>1?"s":""} flagged this alert</div><div class="mu">${esc(T.map(t=>t.p).join(", "))}. A match is context, not proof of compromise.</div></div>`:`<div class="vd lo"><small>THREAT INTELLIGENCE</small><div class="vdt">No matches stored</div><div class="mu">Private lab IPs cannot match external feeds. Use Look up below for public IPs and file hashes.</div></div>`}
${T.map(t=>provCard({p:t.p,status:"match",detail:t.d,info:t.info,url:t.url,stats:t.stats,t:t.t,i:t.i})).join("")}
<h4>Look up now</h4>${I.length?I.map(([v,k,l])=>`<div class="ind"><span class="mu" style="min-width:92px">${l}</span><code>${esc(v)}</code><a href="#" class="chip" data-v="${esc(v)}" onclick="tiRun(this.dataset.v,'tirun');return false">Look up</a></div>`).join(""):'<span class="mu">This event has no public IP or file hash to look up.</span>'}<div id="tirun"></div>`}
const paneTl=()=>`<p class="mu">Related events from the same source IP (or host), from 15 minutes before to 5 minutes after this alert. Low-score noise is hidden.</p><div id="chain" class="mu">Loading...</div>`;
async function loadChain(){const id=EV.id,s=await fetch("/api/chain/"+id).then(r=>r.json());if(!$("chain")||EV.id!==id)return;$("chain").className="chain";
$("chain").innerHTML=s.length>1?s.map(p=>`<div class="step ${p.me?"me":""}" style="--c:${COL[p.severity]}"><div><span class="src ${p.source}">${p.source}</span> <b>${esc(p.desc)}</b>${p.count>1?` <span class="tag t-n">&times;${p.count}</span>`:""}${p.me?' <span class="tag t-c">THIS ALERT</span>':""}</div><div class="mu">${abs(p.t)}${p.count>1?" to "+new Date(p.t_end*1000).toLocaleTimeString():""} &middot; ${esc(p.host)} &middot; score ${p.score}</div></div>`).join(""):'<span class="mu">No other related activity was found around this alert.</span>'}
function paneNt(e){return `<h4>Investigation status</h4><div class="pca"><select id="stsel">${ST.map(([v,l])=>`<option value="${v}" ${e.status===v?"selected":""}>${l}</option>`).join("")}</select><button class="btn primary sm" onclick="saveSt(${e.id})">Save</button><span class="mu" id="stmsg">${e.reopened?"Reopened: new activity since it was resolved.":""}</span></div>
<textarea id="stnote" placeholder="What did you check? What is your conclusion?" style="width:100%;min-height:80px"></textarea>
<h4>History</h4>${(e.history||[]).map(h=>`<div class="rel"><span class="st st-${h.status}">${esc(stl[h.status]||h.status)}</span> <span class="mu">${abs(h.t)}</span>${h.note?`<div style="color:var(--tx);margin-top:4px">${esc(h.note)}</div>`:""}</div>`).join("")||'<span class="mu">No notes yet.</span>'}`}
async function saveSt(id){const r=await fetch("/api/status",{method:"POST",headers:JSONH,body:JSON.stringify({id:id,status:$("stsel").value,note:$("stnote").value})});if(!r.ok){$("stmsg").textContent="Could not save.";return}toast("Status saved");refresh();openEv(id,"nt")}
function renderEv(){const e=EV,tabs=[["ov","Overview"],["ev","Evidence"],["ti","Threat intel"+(e.ti.length?" ("+e.ti.length+")":"")],["tl","Timeline"],["nt","Notes"]];
const nav=curIdx>=0?`<span class="nav" id="evnav"><button class="sm" onclick="navEv(-1)" title="Previous alert (K)">&#8592;</button><span class="mu">${curIdx+1} / ${curList.length}</span><button class="sm" onclick="navEv(1)" title="Next alert (J)">&#8594;</button></span>`:'<span id="evnav" class="mu">Alert details</span>';
const pane=curTab==="ev"?paneEv(e):curTab==="ti"?paneTi(e):curTab==="tl"?paneTl():curTab==="nt"?paneNt(e):paneOv(e);
$("dr").innerHTML=`<div class="dh">${nav}<button class="x" onclick="closeDr()">Close</button></div>
<div class="evh">${ring(e.score,e.severity)}<div><div><span class="pill ${e.severity}">${e.severity}</span> <span class="src ${e.source}">${e.source}</span> ${stPill(e)}</div><h2>${esc(e.desc)}</h2><div class="verdict">${esc(verdict(e))}</div></div></div>
<div class="tabs">${tabs.map(([k,l])=>`<a href="#" class="${curTab===k?"on":""}" onclick="setTab('${k}');return false">${l}</a>`).join("")}</div><div id="pane">${pane}</div>`;
$("dr").classList.add("open");if(curTab==="tl")loadChain()}
async function openEv(id,tab){curIdx=curList.indexOf(id);curTab=tab||"ov";EV=await fetch("/api/event/"+id).then(r=>r.json());renderEv();if(!tab)$("dr").scrollTop=0}
function setTab(t){curTab=t;renderEv()}
function navEv(d){const i=curIdx+d;if(i>=0&&i<curList.length)openEv(curList[i],curTab)}
let TI=null;
const errMsg=m=>!m?"":/40[13]/.test(m)?"API key rejected (HTTP 401/403). Check soc.env.":/429/.test(m)?"Rate limit reached. Wait a minute.":/timed out|URLError|Name or service|Temporary failure/i.test(m)?"Cannot reach the service. Check internet access.":m;
const meter=(a,b)=>`<div class="meter"><i style="width:${Math.min(100,a/b*100)}%;${a>=b?"background:var(--hi)":""}"></i></div>`,shortI=v=>v.length>20?v.slice(0,10)+"..."+v.slice(-6):v;
function tiHealth(s){return `<div class="hc"><b>Local IOC list</b> <span class="stp clean">on</span><div class="mu">${s.local} entries</div><div class="pca"><a href="#" class="chip" onclick="openIoc();return false">Manage list</a></div></div>`+s.providers.map(p=>`<div class="hc"><b>${esc(p.name)}</b> <span class="stp ${p.on?"clean":"off"}">${p.on?"on":"off"}</span>
<div class="mu">${p.lookups} lookups &middot; ${p.matches} matches &middot; ${p.errors} errors</div><div class="mu">${p.last_ok?"last OK "+ago(p.last_ok):"no successful lookup yet"}</div>
${p.quota?`<div class="mu">per minute ${p.quota.used_min}/${p.quota.per_min}</div>${meter(p.quota.used_min,p.quota.per_min)}<div class="mu">per day ${p.quota.used_day}/${p.quota.per_day}</div>${meter(p.quota.used_day,p.quota.per_day)}`:""}
${p.last_error?`<div style="color:var(--me-t);margin-top:4px">${esc(errMsg(p.last_error))}</div>`:""}${p.on?"":`<a class="chip" target="_blank" rel="noopener" href="${esc(p.keyurl)}">Get a free key</a>`}</div>`).join("")}
function tiHist(){const f=$("hf").value,q=($("hq").value||"").toLowerCase(),L=(TI.log||[]).filter(l=>(!f||l.status===f)&&(!q||l.ind.toLowerCase().includes(q)));
$("tilog").innerHTML=L.length?`<table style="width:100%"><thead><tr><th>When</th><th>Source</th><th>Indicator</th><th>Result</th><th></th></tr></thead><tbody>${L.map(l=>`<tr style="cursor:default"><td>${ago(l.t)}</td><td>${esc(l.p)}</td><td title="${esc(l.ind)}"><code>${esc(shortI(l.ind))}</code></td><td><span class="stp ${l.status}">${STL[l.status]||l.status}</span><div class="mu">${esc(l.status==="error"?errMsg(l.detail):l.detail)}</div></td><td><a href="#" class="chip" data-v="${esc(l.ind)}" onclick="tiRerun(this.dataset.v);return false">Re-run</a>${l.url?`<a class="chip" target="_blank" rel="noopener" href="${esc(l.url)}">Report</a>`:""}</td></tr>`).join("")}</tbody></table>`:'<span class="mu">No lookups match. Lookups run for public IPs and file hashes only.</span>'}
const tiRerun=v=>{$("tt").value=v;testTi()},tiEx=v=>{$("tt").value=v};
async function openTi(){TI=await fetch("/api/ti/status").then(r=>r.json());
$("dr").innerHTML=`<div class="dh"><b>Threat intelligence</b><button class="x" onclick="closeDr()">Close</button></div><div class="tih" id="tih">${tiHealth(TI)}</div>
<h4>Test indicators</h4><textarea id="tt" rows="2" placeholder="Public IP or SHA256. Up to 5, separated by spaces, commas or new lines" style="width:100%"></textarea>
<div class="pca"><button class="sm" onclick="tiEx('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')">EICAR test hash</button><button class="sm" onclick="tiEx('8.8.8.8')">8.8.8.8 (clean)</button><button class="btn primary sm" onclick="testTi()">Run test</button><span class="mu">VirusTotal free tier: 4 lookups per minute</span></div><div id="ttr"></div>
<h4>Lookup history</h4><div class="pca"><select id="hf" onchange="tiHist()"><option value="">All results</option><option value="match">Match</option><option value="clean">Clean</option><option value="error">Error</option></select><input id="hq" placeholder="Filter by indicator" oninput="tiHist()"></div><div id="tilog"></div>`;
$("dr").classList.add("open");tiHist()}
async function testTi(){const toks=$("tt").value.split(/[\s,;]+/).filter(Boolean).slice(0,5);if(!toks.length)return;$("ttr").innerHTML="";
for(const v of toks){const box=document.createElement("div");$("ttr").appendChild(box);box.innerHTML='<span class="mu">Checking '+esc(v)+'...</span>';const r=await fetch("/api/ti/test",{method:"POST",headers:JSONH,body:JSON.stringify({indicator:v})});const d=await r.json();box.innerHTML=r.ok?tiResultsHtml(d):`<div class="vd"><code>${esc(v)}</code><div class="mu">${esc(d.detail||"error")}</div></div>`}
TI=await fetch("/api/ti/status").then(r=>r.json());if($("tih")){$("tih").innerHTML=tiHealth(TI);tiHist()}}
function tunChart(h){const n=h.kept.length,W=640,Hh=150,L=30,B=22,T=8,pw=W-L-4,ph=Hh-T-B,bw=pw/n,mx=Math.max(1,...h.kept.map((k,i)=>k+h.hidden[i])),tf=i=>new Date(h.hours[i]*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});
let s=`<svg viewBox="0 0 ${W} ${Hh}" width="100%"><line x1="${L}" y1="${T+ph}" x2="${W}" y2="${T+ph}" style="stroke:var(--line)"/><text x="2" y="${T+8}" fill="#8fa0c4" font-size="10">${mx}</text><text x="2" y="${T+ph}" fill="#8fa0c4" font-size="10">0</text>`;
h.kept.forEach((k,i)=>{let y=T+ph;[[k-h.down[i],"var(--acc)","kept"],[h.down[i],"var(--me)","kept with a lowered score"],[h.hidden[i],"#64748b","hidden by tuning"]].forEach(([v,c,l])=>{const hh=v/mx*ph;if(hh>0){y-=hh;s+=`<rect x="${L+i*bw+1}" y="${y}" width="${bw-2}" height="${hh}" fill="${c}" rx="1.5"><title>${tf(i)}: ${v} ${l}</title></rect>`}})});
s+=[0,6,12,18,23].map(i=>`<text x="${L+i*bw}" y="${Hh-6}" fill="#8fa0c4" font-size="10">${tf(i)}</text>`).join("");
return s+`</svg><div class="mu"><span style="color:var(--acc)">&#9632;</span> kept &nbsp;<span style="color:var(--me)">&#9632;</span> kept, score lowered &nbsp;<span style="color:#64748b">&#9632;</span> hidden by tuning</div>`}
const ruleCard=r=>{const now=Date.now()/1000,exp=r.expires?(r.expires<now?"expired":"expires in "+Math.max(1,Math.round((r.expires-now)/86400))+" d"):"no expiry";
return `<div class="rule ${r.state!=="active"?"off":""}"><div style="display:flex;justify-content:space-between;gap:10px;align-items:center"><div><b>${esc(r.msg)}</b><div class="mu">${esc(r.source)} &middot; ${esc(r.host)}${r.process?" &middot; only when written by "+esc(bn(r.process)):" &middot; all processes"}</div></div>
<label class="sw"><input type="checkbox" ${r.state==="active"?"checked":""} ${r.state==="expired"?"disabled":""} onchange="togRule(${r.id},this.checked)"><span></span></label></div>
<div class="mu" style="margin-top:6px">created ${ago(r.created)} &middot; ${r.hits} ignored since &middot; ${r.removed} stored hidden at creation &middot; ${r.last_hit?"last hit "+ago(r.last_hit):"no hits yet"} &middot; ${exp} &middot; <a href="#" class="hl" onclick="delRule(${r.id});return false">delete</a></div></div>`};
async function openTuning(){const t=await fetch("/api/tuning").then(r=>r.json()),k=t.tiles;
$("dr").innerHTML=`<div class="dh"><b>Alert tuning</b><button class="x" onclick="closeDr()">Close</button></div>
<div class="tt4"><div><b>${k.rules_active}</b><small>rules active</small></div><div><b>${k.hidden}</b><small>hidden (24 h)</small></div><div><b>${k.downgraded}</b><small>score lowered (24 h)</small></div><div><b>${k.reduction}%</b><small>noise reduction</small></div></div>
<div class="mu">Noise reduction is the share of incoming events in the last 24 h that were hidden or given a lower score. Hidden counts start when the engine starts.</div>
<h4>Alerts per hour, with and without tuning</h4>${tunChart(t.hourly)}
<h4>Noisiest alerts (candidates to suppress)</h4>${t.noisy.map(n=>`<div class="noisy"><div><b>${esc(n.desc)}</b><div class="mu">${esc(n.host)} &middot; ${n.count} times${n.proc?" &middot; "+esc(bn(n.proc)):""}${n.risky?' &middot; <span style="color:var(--hi-t)">includes high or correlated alerts</span>':""}</div></div><button class="sm" onclick="openSup(${n.id},'tuning')">Suppress...</button></div>`).join("")||'<span class="mu">No repeating alerts in the last 24 hours.</span>'}
<h4>Your suppression rules (${t.rules.length})</h4>${t.rules.map(ruleCard).join("")||'<span class="mu">No rules yet. Suppress an alert from the list above or from its detail panel.</span>'}
<h4>Built-in rules</h4><details><summary class="mu">Trusted Windows writers, paths and noise caps</summary><p class="mu">File-drop alerts written by these processes are lowered to a score of 20:</p>
<div>${t.builtin.writers.map(w=>`<span class="chip">${esc(w)}</span>`).join("")}${t.custom.map(w=>`<span class="chip">${esc(w)} <a href="#" data-v="${esc(w)}" onclick="trustSet(this.dataset.v,true);return false">&#10005;</a></span>`).join("")}</div>
<div class="pca"><input id="tw" placeholder="Add a trusted process, e.g. mytool.exe"><button class="sm" onclick="trustSet($('tw').value,false)">Add</button></div>
<p class="mu">Also lowered when the file is under: ${t.builtin.paths.map(esc).join(", ")}</p><p class="mu">Always ignored: ${t.builtin.patterns.map(esc).join(", ")}</p><p class="mu">${t.builtin.noise.map(esc).join(" ")}</p></details>`;$("dr").classList.add("open")}
async function togRule(id,on){await fetch("/api/suppress/toggle",{method:"POST",headers:JSONH,body:JSON.stringify({id:id,enabled:on})});toast(on?"Rule turned on":"Rule turned off");refresh();openTuning()}
async function delRule(id){if(!confirm("Delete this rule? Alerts it hid will not come back."))return;await fetch("/api/suppress/remove",{method:"POST",headers:JSONH,body:JSON.stringify({id:id})});openTuning()}
async function trustSet(v,rm){v=String(v||"").trim();if(!v)return;const r=await fetch("/api/trusted",{method:"POST",headers:JSONH,body:JSON.stringify({name:v,remove:rm})});if(!r.ok){toast("Use letters, numbers, dots and dashes only");return}toast(rm?"Removed":"Added: applies to new events");openTuning()}
async function openSup(id,from){const e=await fetch("/api/event/"+id).then(r=>r.json()),proc=(e.extra||{}).process,back=from==="tuning"?"openTuning()":`openEv(${id},'ov')`;
$("dr").innerHTML=`<div class="dh"><a href="#" class="hl" onclick="${back};return false">&larr; Back</a><button class="x" onclick="closeDr()">Close</button></div>
<h2>Suppress this alert</h2><p class="mu"><b style="color:var(--tx)">${esc(e.desc)}</b><br>on ${esc(e.host)}</p>
<h4>What should it match?</h4><label class="rd"><input type="radio" name="sc" value="0" checked onchange="supPrev(${id})"> Every alert with this description on this host</label>
${proc?`<label class="rd"><input type="radio" name="sc" value="1" onchange="supPrev(${id})"> Only when written by <code>${esc(bn(proc))}</code></label>`:""}
<h4>For how long?</h4><select id="sdur"><option value="0">Until I remove it</option><option value="1">1 day</option><option value="7">7 days</option><option value="30">30 days</option></select>
<div class="warn" id="sprev">Checking the impact...</div>
<div class="pca"><button class="btn primary sm" onclick="supGo(${id})">Create rule</button><a href="#" class="hl" onclick="${back};return false">Cancel</a></div>`;$("dr").classList.add("open");supPrev(id)}
const supBp=()=>(document.querySelector("input[name=sc]:checked")||{}).value==="1";
async function supPrev(id){const c=(await fetch(`/api/suppress/preview?id=${id}&by_process=${supBp()}`).then(r=>r.json())).count;$("sprev").innerHTML=`This rule would hide <b>${c}</b> stored alert${c===1?"":"s"} right now and ignore matching alerts from now on. You can undo it right after creating it, and switch it off later in Tuning.`}
async function supGo(id){const r=await fetch("/api/suppress",{method:"POST",headers:JSONH,body:JSON.stringify({id:id,by_process:supBp(),expires_days:+$("sdur").value})}),d=await r.json();if(!r.ok){toast(d.detail||"Could not create the rule");return}
toast("Rule created: "+d.removed+" stored alert"+(d.removed===1?"":"s")+" hidden",()=>undoSup(d.rule));refresh();openTuning()}
async function undoSup(rid){const r=await fetch("/api/suppress/undo",{method:"POST",headers:JSONH,body:JSON.stringify({id:rid})});toast(r.ok?"Undone: alerts restored":"Nothing to undo");refresh();if($("dr").classList.contains("open"))openTuning()}
const ICON={pulse:'<svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>',shield:'<svg viewBox="0 0 24 24"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/></svg>',
globe:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>',link:'<svg viewBox="0 0 24 24"><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="12" r="2.5"/><path d="M8.5 12h7"/></svg>',
eye:'<svg viewBox="0 0 24 24"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',sliders:'<svg viewBox="0 0 24 24"><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4"/></svg>'};
function filt(id,v){["source","severity","q","status"].forEach(i=>$(i).value="");$("corr").checked=false;$("ti").checked=false;
if(id==="corr")$("corr").checked=true;else $(id).value=v;refresh();$("alerts").scrollIntoView({behavior:"smooth"})}
function extras(o){const s=o.sources,f=o.feeds,t=o.ti_stats,k=o.kpi,tu=o.tuning;
$("posture").textContent=k.high?"Attention needed":k.medium?"Monitor":"Normal";$("posture").style.color=k.high?"var(--hi-t)":k.medium?"var(--me-t)":"var(--lo-t)";
const cap=[["Endpoint monitoring","Wazuh agents and Sysmon on Windows and Linux hosts",(s.wazuh||0)+" events","filt('source','wazuh')",ICON.pulse],
["Network intrusion detection","Suricata rules watching lab traffic",(s.suricata||0)+((s.suricata||0)===1?" alert":" alerts"),"filt('source','suricata')",ICON.shield],
["Traffic analysis","Zeek connection logs with port-scan detection",(s.zeek||0)+" connections","filt('source','zeek')",ICON.globe],
["Correlation engine","Links scans, logins and file activity into attack chains",k.correlated+" correlated","filt('corr',true)",ICON.link],
["Threat intelligence","Local blocklist, ThreatFox and VirusTotal",k.ti+" matches","openTi()",ICON.eye],
["Alert tuning","Noise capping and suppression rules",tu.rules+" rules, "+(tu.auto_dropped+tu.auto_lowered)+" auto-tuned","openTuning()",ICON.sliders]];
$("caps").innerHTML=cap.map(([n,d,m,a,i])=>`<div class="cap" onclick="${a}"><div class="ic">${i}</div><h4>${n}</h4><p>${d}</p><div class="cm">${m}</div><span class="more">Open &rarr;</span></div>`).join("");
const L=[["Wazuh",(s.wazuh||0)+" events",1],["Suricata",(s.suricata||0)+((s.suricata||0)===1?" alert":" alerts"),1],["Zeek",(s.zeek||0)+" connections",1]],
R=[["Local IOC list",f.local+" entries",1],["ThreatFox",t.ThreatFox.lookups+" lookups",f.threatfox],["VirusTotal",t.VirusTotal.lookups+" lookups",f.virustotal]],ys=[50,130,210];
const node=(x,y,[n,m,on])=>`<rect x="${x}" y="${y-24}" width="150" height="48" rx="12" style="fill:var(--nodebg)" stroke="${on?"#3b6bff":"#2a3556"}"/><circle cx="${x+14}" cy="${y-8}" r="4" fill="${on?"#22c55e":"#64748b"}"/><text x="${x+26}" y="${y-4}" fill="currentColor" font-size="13" font-weight="600">${n}</text><text x="${x+14}" y="${y+14}" fill="#8fa0c4" font-size="11">${m}${on?"":" (off)"}</text>`;
let g='<svg viewBox="0 0 700 260" width="100%"><defs><radialGradient id="cg"><stop offset="0" stop-color="#5b8dff"/><stop offset="1" stop-color="#16307a"/></radialGradient></defs>';
L.forEach((n,i)=>g+=`<path class="flow" d="M185 ${ys[i]} C260 ${ys[i]},270 130,306 130" fill="none" stroke="#3b6bff" stroke-width="1.6"/>`);
R.forEach((n,i)=>g+=`<path class="flow" d="M515 ${ys[i]} C440 ${ys[i]},430 130,394 130" fill="none" stroke="${n[2]?"#3b6bff":"#2a3556"}" stroke-width="1.6"/>`);
g+=`<circle cx="350" cy="130" r="58" fill="#3b6bff" opacity=".18"/><circle cx="350" cy="130" r="46" fill="url(#cg)" stroke="#8bb4ff" stroke-width="1.5"/><text x="350" y="127" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">Engine</text><text x="350" y="144" text-anchor="middle" fill="#cfe0ff" font-size="10">correlate &middot; score</text>`;
L.forEach((n,i)=>g+=node(35,ys[i],n));R.forEach((n,i)=>g+=node(515,ys[i],n));
g+='<text x="110" y="248" text-anchor="middle" fill="#8fa0c4" font-size="11">SENSORS</text><text x="590" y="248" text-anchor="middle" fill="#8fa0c4" font-size="11">THREAT INTELLIGENCE</text></svg>';
$("ecosvg").innerHTML=g}
const ST=[["new","New"],["investigating","Investigating"],["resolved","Resolved"],["false_positive","False positive"]],stl=Object.fromEntries(ST);
const stPill=e=>`<span class="st st-${e.status}">${stl[e.status]}</span>${e.reopened?'<span class="tag t-t">REOPENED</span>':""}`;
function fparams(){const p=new URLSearchParams({hours:$("hours").value,q:$("q").value,source:$("source").value,severity:$("severity").value,status:$("status").value,corr_only:$("corr").checked,ti_only:$("ti").checked});if(tRange){p.set("t_from",tRange[0]);p.set("t_to",tRange[1])}return p}
function exportCsv(){location.href="/api/export.csv?"+fparams()}
function setTheme(t){document.documentElement.dataset.theme=t;$("theme").textContent=t==="light"?"Dark":"Light";try{localStorage.setItem("soc-theme",t)}catch(e){}}
function toggleTheme(){setTheme(document.documentElement.dataset.theme==="light"?"dark":"light")}
let _th;addEventListener("beforeprint",()=>{_th=document.documentElement.dataset.theme;document.documentElement.dataset.theme="light"});addEventListener("afterprint",()=>{document.documentElement.dataset.theme=_th||"dark"});
async function openHost(name){const d=await fetch("/api/host?name="+encodeURIComponent(name)+"&hours="+$("hours").value).then(r=>r.json());const k=d.kpi;
$("dr").innerHTML=`<button class="x" onclick="$('dr').classList.remove('open')">Close</button><div class="mu">HOST</div><h2>${esc(d.name)}</h2>
<div class="hk"><div><b>${k.total}</b><small>events</small></div><div><b style="color:var(--hi-t)">${k.high}</b><small>high</small></div><div><b style="color:var(--me-t)">${k.medium}</b><small>medium</small></div><div><b style="color:var(--lo-t)">${k.low}</b><small>low</small></div></div>
<div class="mu" style="margin-top:8px">${d.first?"First seen "+abs(d.first)+" &middot; last seen "+abs(d.last):"No events in this time range"}</div>
<h4>Activity</h4>${tlSvg(d.timeline)}
<h4>Sources</h4>${Object.entries(d.sources).map(([s,c])=>`<span class="src ${s}">${s}</span> <b>${c}</b> &nbsp;`).join("")||'<span class="mu">none</span>'}
<h4>Top techniques</h4>${d.mitre.map(([m,c])=>mlink(m).replace("</a>"," &times;"+c+"</a>")).join("")||'<span class="mu">none</span>'}
<h4>Top alert types</h4>${d.top.map(t=>`<div class="rel">${esc(t.desc)} &middot; ${t.count}&times; &middot; max score ${t.score}</div>`).join("")||'<span class="mu">none</span>'}
<h4>Latest alerts</h4>${d.alerts.map(a=>`<div class="rel" style="cursor:pointer" onclick="openEv(${a.id})"><span class="pill ${a.severity}">${a.severity}</span> ${esc(a.desc)}${a.count>1?" &times;"+a.count:""} &middot; ${ago(a.t)} &middot; <span style="white-space:nowrap">${esc(stl[a.status])}</span></div>`).join("")||'<span class="mu">none</span>'}`;
$("dr").classList.add("open")}
try{setTheme(localStorage.getItem("soc-theme")||"dark")}catch(e){setTheme("dark")}
$("hours").addEventListener("input",()=>{tRange=null});
["hours","q","source","severity","corr","ti","status"].forEach(i=>$(i).addEventListener("input",refresh));
$("pause").onclick=()=>{paused=!paused;$("pause").textContent=paused?"Resume":"Pause";$("live").classList.toggle("paused",paused);if(!paused)refresh()};
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeDr();else if(!/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)&&$("evnav")&&$("evnav").className==="nav"&&$("dr").classList.contains("open")){if(e.key==="j")navEv(1);if(e.key==="k")navEv(-1)}});
refresh();setInterval(refresh,5000);
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return PAGE
