"""Standalone fixed-path root entry point. No command-line operation selection."""
import json
import os
from pathlib import Path
import signal
import sys
sys.dont_write_bytecode = True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_v2.broker import Broker
from infra_deploy.protocol import decode, MAX_REQUEST, Rejected


def main():
    if len(sys.argv)!=1 or os.geteuid()!=0:
        print("Expected fixed root entry point with no arguments",file=sys.stderr); return 2
    os.umask(0o077)
    try:
        signal.alarm(20)
        try: payload=decode(sys.stdin.buffer.read(MAX_REQUEST+1))
        finally: signal.alarm(0)
        print(json.dumps(Broker().handle(payload),separators=(",",":"))); return 0
    except Rejected as exc:
        print("infra-control: "+str(exc),file=sys.stderr); return 1
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("infra-control: invalid request, host state or local configuration",file=sys.stderr); return 1

if __name__=="__main__":
    raise SystemExit(main())
