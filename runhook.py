import argparse
import json
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "PokeXGames", "pxgme.exe")


def clientlog(d):
    p = os.path.join(d, "mydata", "logs")
    try:
        f = max((os.path.join(p, x) for x in os.listdir(p) if x.endswith(".log")), key=os.path.getmtime)
        with open(f, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except (OSError, ValueError):
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=EXE)
    ap.add_argument("--timeout", type=float, default=40)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    exe = os.path.abspath(a.exe)
    d = os.path.dirname(exe)
    log = open(os.path.join(HERE, "hook_out.jsonl"), "w", encoding="utf-8")
    ev = []

    dev = frida.get_local_device()
    pid = dev.spawn([exe], cwd=d)
    ses = dev.attach(pid)
    with open(os.path.join(HERE, "hwidhook.js"), encoding="utf-8") as fh:
        sc = ses.create_script(fh.read())

    def on_msg(m, _):
        if m["type"] == "send":
            p = m["payload"]
            ev.append(p)
            log.write(json.dumps(p, ensure_ascii=False) + "\n")
            log.flush()
            print(p)
        else:
            print(m, file=sys.stderr)

    sc.on("message", on_msg)
    sc.load()
    dev.resume(pid)
    t0 = time.time()
    running = None
    try:
        while time.time() - t0 < a.timeout:
            time.sleep(0.5)
            got = (any(e.get("tag") == "engine-enter" and e.get("agg") and e.get("mode") == 0 for e in ev)
                   and any(e.get("tag") == "engine-enter" and e.get("salt") and e.get("mode") == 1 and e.get("inLen") == 56 for e in ev))
            if not got:
                continue
            if running is None:
                if "Running..." in clientlog(d):
                    running = time.time()
            elif time.time() - running >= 2:
                break
    finally:
        if a.keep:
            ses.detach()
        else:
            try:
                dev.kill(pid)
            except frida.InvalidOperationError:
                pass
        log.close()


if __name__ == "__main__":
    main()
