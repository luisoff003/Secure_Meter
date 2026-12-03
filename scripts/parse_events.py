#!/usr/bin/env python3
"""Turn the EVT lines of a QEMU UART log into results.json for the web page.

  [S] EVT,fault=SECUREFAULT,from=NS,sfsr=AUVIOL|SFARVALID,...   (Secure witness)
  [NS] EVT,attack=read_key,from=NS,result=SECUREFAULT,...        (NS harness)

Each attack is paired with the Secure-side events logged since the previous
attack, so every claim the NS side makes comes with the Secure world's own
record. Signed meter reports are re-checked with HMAC-SHA256 using the
test-only factory key, the way a utility backend would check them.
"""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import re
import subprocess
import sys

FACTORY_KEY = bytes(range(0x40, 0x60))   # must match nonsecure/main.c
LINE = re.compile(r"^\[(S|NS)\] EVT,(.*)$")


def parse_kv(body: str) -> dict:
    out = {}
    for part in body.split(","):
        k, _, v = part.partition("=")
        out[k.strip()] = v.strip()
    return out


def git_commit() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def verify_mac(ev: dict) -> bool:
    try:
        dev = bytes.fromhex(ev["device_id"])
        msg = dev + int(ev["counter"]).to_bytes(4, "little") + \
            int(ev["reading_wh"]).to_bytes(4, "little")
        want = hmac.new(FACTORY_KEY, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(want, ev["mac"])
    except (KeyError, ValueError):
        return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("-o", "--out", default="build/results.json")
    ap.add_argument("--variant", default="trustzone",
                    help="build variant label (trustzone / no-trustzone)")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 unless every attack is BLOCKED and every MAC verifies")
    a = ap.parse_args()

    lines = pathlib.Path(a.log).read_text(encoding="utf-8").splitlines()
    events, attacks, reports, stages = [], [], [], []
    pending_secure = []

    for n, line in enumerate(lines, 1):
        m = LINE.match(line.strip())
        if not m:
            continue
        world, ev = m.group(1), parse_kv(m.group(2))
        ev_rec = {"line": n, "world": world, **ev}
        events.append(ev_rec)

        if world == "S":
            pending_secure.append(ev_rec)
            if ev.get("svc") == "meter_report" and ev.get("result") == "OK":
                reports.append({**ev, "line": n, "mac_verified": verify_mac(ev)})
        elif "stage" in ev:
            stages.append({"name": ev["stage"], "line": n})
            pending_secure = []
        elif "attack" in ev:
            attacks.append({
                "name": ev["attack"],
                "stage": stages[-1]["name"] if stages else None,
                "result": ev.get("result"),
                "verdict": ev.get("verdict"),
                "sfsr": ev.get("sfsr"),
                "target": ev.get("target"),
                "ret": ev.get("ret"),
                "line": n,
                "secure_evidence": pending_secure,
            })
            pending_secure = []

    summary = next((e for e in events if e.get("summary")), None)
    result = {
        "project": "secure-meter",
        "variant": a.variant,
        "commit": git_commit(),
        "run_url": (f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"
                    f"/actions/runs/{os.environ['GITHUB_RUN_ID']}"
                    if "GITHUB_RUN_ID" in os.environ else None),
        "date": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "summary": summary,
        "attacks": attacks,
        "reports": reports,
        "stages": stages,
        "events": events,
    }
    out = pathlib.Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    blocked = sum(1 for x in attacks if x["verdict"] == "BLOCKED")
    macs_ok = all(r["mac_verified"] for r in reports)
    print(f"attacks: {blocked}/{len(attacks)} blocked; reports: {len(reports)}, "
          f"MACs {'verified' if macs_ok else 'MISMATCH'}; -> {out}")
    for x in attacks:
        print(f"  {x['verdict'] or '?':10} {x['name']:32} {x['result']} {x['sfsr'] or ''}")

    if a.strict:
        bad = (not attacks or blocked != len(attacks) or not reports or not macs_ok
               or not summary or summary.get("result") != "PASS")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
