"""Private repo only. Send data to a single fixed command; never evaluate intent as code."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    os.umask(0o077)
    path=Path("requests/current.json")
    if path.is_symlink() or not path.is_file() or path.stat().st_size>32768: raise ValueError("Invalid intent file")
    def unique(pairs):
        result=dict(pairs)
        if len(result)!=len(pairs): raise ValueError("Duplicate key")
        return result
    seq=json.loads(path.read_bytes(),object_pairs_hook=unique)
    if type(seq) is not list or not 1<=len(seq)<=2: raise ValueError("Use one request or enroll + deploy")
    app=seq[0].get("app")
    if not isinstance(app,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,23}",app): raise ValueError("Invalid app")
    if len(seq)==2 and [x.get("op") for x in seq]!=["enroll","deploy"]: raise ValueError("Invalid sequence")
    for req in seq:
        if req.get("v")!=2 or req.get("env")!="staging" or req.get("app")!=app or req.get("op") not in ("enroll","deploy","status","rollback"):
            raise ValueError("Unexpected intent")
    host,port=os.environ["HOST"],os.environ.get("PORT") or "22"
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}",host) or not re.fullmatch(r"[0-9]{1,5}",port) or not 1<=int(port)<=65535:
        raise ValueError("Invalid SSH endpoint")
    with tempfile.TemporaryDirectory() as d:
        key,pin=Path(d)/"key",Path(d)/"known_hosts"
        for file,name in ((key,"KEY"),(pin,"PIN")):
            secret=os.environ.pop(name)
            if not secret.strip() or len(secret)>32768: raise ValueError("Missing or oversized SSH configuration")
            file.write_text(secret.replace("\r\n","\n").rstrip()+"\n"); file.chmod(0o600)
        lookup=host if int(port)==22 else "["+host+"]:"+port
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":d}
        subprocess.run(["ssh-keygen","-F",lookup,"-f",str(pin)],env=env,check=True,stdout=subprocess.DEVNULL)
        args=["ssh","-F","/dev/null","-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes",
              "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(pin),"-o","GlobalKnownHostsFile=/dev/null",
              "-o","ClearAllForwardings=yes","-o","ForwardAgent=no","-o","ConnectTimeout=15","-o","ServerAliveInterval=15",
              "-o","ServerAliveCountMax=3","-p",port,"-i",str(key),"infra-ci-control@"+host,"control"]
        for req in seq:
            result=subprocess.run(args,input=json.dumps(req).encode(),stdout=subprocess.PIPE,env=env,check=True,timeout=1600)
            resp=json.loads(result.stdout)
            # Return only deployment facts; never log runtime.env or SSH material.
            summary={k:resp[k] for k in ("app","domain","project","status","result","enrolled","changed") if k in resp}
            for k in ("current","previous","pending"):
                if k in resp: summary[k]=resp[k].get("release") if resp[k] else None
            print(json.dumps(summary,separators=(",",":")),flush=True)

if __name__=="__main__": main()
