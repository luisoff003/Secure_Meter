#!/usr/bin/env python3
"""Boot secure + non-secure images in QEMU (mps2-an505), capture UART output,
save it as a log and check it against an ordered list of expected lines.

Exit status is non-zero on timeout, a QEMU failure exit (semihosting
RunTimeError) or a missing expected line.
"""
import argparse
import pathlib
import subprocess
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-arm")
    ap.add_argument("--secure", required=True)
    ap.add_argument("--nonsecure", required=True)
    ap.add_argument("--log", default="build/qemu.log")
    ap.add_argument("--expect", help="file with substrings that must appear, in order")
    ap.add_argument("--timeout", type=float, default=30.0)
    a = ap.parse_args()

    cmd = [
        a.qemu, "-M", "mps2-an505", "-cpu", "cortex-m33", "-nographic",
        "-semihosting-config", "enable=on,target=native",
        "-kernel", a.secure,
        "-device", f"loader,file={a.nonsecure}",
    ]
    print("$", " ".join(cmd), flush=True)

    rc = None
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=a.timeout)
        raw, rc = p.stdout, p.returncode
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""

    text = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "")
    log = pathlib.Path(a.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(text, encoding="utf-8")
    print(text)

    problems = []
    if rc is None:
        problems.append(f"QEMU timed out after {a.timeout:.0f}s")
    elif rc != 0:
        problems.append(f"QEMU exited with status {rc} (firmware reported failure)")

    if a.expect:
        pos = 0
        for want in pathlib.Path(a.expect).read_text(encoding="utf-8").splitlines():
            want = want.strip()
            if not want or want.startswith("#"):
                continue
            at = text.find(want, pos)
            if at < 0:
                problems.append(f"missing (in order): {want!r}")
                break
            pos = at + len(want)

    for prob in problems:
        print(f"::error::{prob}")
    print("run_qemu:", "FAIL" if problems else "OK", f"(log: {log})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
