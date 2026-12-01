#!/usr/bin/env python3
# Attach Frida to LINE, load linehook.js, stream messages to stdout + a log file.
import sys, time, json, codecs
import frida

OUT = "/private/tmp/claude-501/-Users-alice-Desktop/1d20c00a-ca70-4786-8dcd-20540baa670e/scratchpad/line-capture.log"
SCRIPT = "/private/tmp/claude-501/-Users-alice-Desktop/1d20c00a-ca70-4786-8dcd-20540baa670e/scratchpad/linehook.js"
TARGET = "jp.naver.line.android"

logf = codecs.open(OUT, "a", "utf-8")

def emit(s):
    print(s, flush=True)
    logf.write(s + "\n"); logf.flush()

def on_message(msg, data):
    if msg.get("type") == "send":
        p = msg["payload"]
        k = p.get("k")
        if k == "CALL":
            emit(">>> CALL %s\n    %s" % (p.get("m"), p.get("v")))
        elif k == "REPLY":
            emit("<<< REPLY %s\n    %s" % (p.get("m"), p.get("v")))
        elif k == "FRAME":
            emit("    [FRAME tid=%s len=%d] %s" % (p.get("tid"), len(p.get("hex",""))//2, p.get("hex")))
        elif k in ("INFO", "ERR"):
            emit("[%s] %s" % (k, p.get("v")))
    elif msg.get("type") == "error":
        emit("[FRIDA ERROR] %s" % msg.get("description"))

def main():
    dev = frida.get_usb_device(timeout=10)
    emit("[*] device: %s" % dev.name)
    # attach by explicit pid (resolved via adb pidof); frida get_process by name
    # doesn't match LINE reliably, and spawn trips anti-tamper.
    pid = int(sys.argv[2]) if len(sys.argv) > 2 else None
    if not pid:
        emit("[!] need pid arg"); return
    session = dev.attach(pid)
    emit("[*] attached pid=%s" % pid)
    with open(SCRIPT) as f:
        src = f.read()
    script = session.create_script(src)
    script.on("message", on_message)
    script.load()
    emit("[*] script loaded; capturing. Ctrl-C to stop.")
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    if dur:
        time.sleep(dur)
    else:
        sys.stdin.read()

if __name__ == "__main__":
    main()
