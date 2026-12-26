"""Generate the ONLY permitted IoT-aware broker hotfix from the canonical old bytes.

No imports from this file at runtime. The inserted code uses only the old
broker's dependencies. No new remote operations, ports, mounts, or rights.
"""
import hashlib
import time
from pathlib import Path
from control_v2.iot_real_release import APPROVED_RELEASE, REVIEWED_RELEASES
from control_v2.iot_real_candidate import PROJECT, CAPS, MONGO, MQTT

OLD_SHA = "e8a31af4842a6bd79afa0c6c257130f90970ae6ea76ffa451664d5317800b54c"

GUARD = '''
    def iot_real_reservation(self,r):
        # This runs ONLY under the global operation lock. Reloaded host policy is current.
        if r["op"]=="status": return
        root=self.root/"iot-real"
        journal=root/"cutover-state.json"
        ids=self.docker.run(["ps","-q","--filter","label=com.docker.compose.project="+_IOT_REAL_PROJECT],30).splitlines()
        if not journal.exists() and not journal.is_symlink():
            # Includes a private candidate left running by an interrupted preparation.
            require(not ids,"IoT candidate exists without completed migration; admin review required")
            require(not (self.spec["owner"]=="peppa2k3" and self.spec["zone"]=="techreview.io.vn"
                         and self.spec["max_apps"]==1 and self.spec["memory_mib"]==1280
                         and set(self.spec["aliases"])=={"personal-profile"}),
                    "Narrowed IoT policy without its migration journal")
            return
        private_dir(root,self.uid)
        require(stat.S_IMODE(root.stat().st_mode)==0o700,"Unsafe IoT reservation root")
        safe_path(journal,self.uid,private=True)
        require(journal.stat().st_nlink==1 and stat.S_IMODE(journal.stat().st_mode)==0o600,"Unsafe IoT reservation journal")
        raw=read_small(journal,self.uid)
        s=decode(raw)
        require(type(s) is dict and raw==data(s) and set(s)=={"version","phase","release","old_policy","old_marker","demo_sha","profile_sha","key_sha","sudo_sha"}
                and type(s["version"]) is int and s["version"]==1 and s["release"]==_IOT_REAL_RELEASE,
                "Unexpected IoT reservation journal")
        old=policy(s["old_policy"])
        profile={"repo":"profile_personal","template":"profile-pg-v1","domain":"profile.techreview.io.vn"}
        demo={"repo":"iot-platform","template":"web8080-v1","domain":"iot.techreview.io.vn"}
        require(old["owner"]=="peppa2k3" and old["zone"]=="techreview.io.vn"
                and old["aliases"]=={"personal-profile":profile,"iot-platform":demo}
                and old["max_apps"]==2 and old["memory_mib"]==1536 and old["cpu_millis"]==2000,
                "Unexpected original IoT policy")
        narrowed=policy({**old,"aliases":{"personal-profile":profile},"max_apps":1,"memory_mib":1280,"cpu_millis":1550})
        marker=s["old_marker"]
        require(type(marker) is dict and set(marker)=={"v","account","policy_sha256","public_key_sha256"}
                and marker["v"]==2 and marker["account"]=="infra-ci-control"
                and marker["policy_sha256"]==hashlib.sha256(data(old)).hexdigest(),"IoT reservation marker drift")
        if s["phase"]=="rolled_back":
            require(self.spec==old and not ids and read_small(self.root/"installation.json",self.uid)==data(marker),
                    "IoT rollback state uncertain; admin review required")
            return
        require(s["phase"]=="completed" and self.spec==narrowed,
                "IoT migration incomplete or policy changed; profile mutations refused")
        marker={**marker,"policy_sha256":hashlib.sha256(data(narrowed)).hexdigest()}
        require(read_small(self.root/"installation.json",self.uid)==data(marker),"IoT active marker drift")
        require(r["app"]=="personal-profile" and r["op"] in ("deploy","rollback"),
                "Only existing profile deploy/rollback is supported while IoT owns the remaining quota")
        # Only specific metadata fields; full inspect can include credential-bearing env.
        fmt='{"image":{{json .Config.Image}},"labels":{{json .Config.Labels}},"running":{{json .State.Running}},"healthy":{{json .State.Health.Status}},"mem":{{json .HostConfig.Memory}},"cpu":{{json .HostConfig.NanoCpus}},"pids":{{json .HostConfig.PidsLimit}},"privileged":{{json .HostConfig.Privileged}}}'
        images={"app":_IOT_REAL_RELEASE["images"]["app"],"mongo":_IOT_REAL_MONGO,"mosquitto":_IOT_REAL_MQTT}
        seen=set()
        for cid in ids:
            require(re.fullmatch(r"[a-f0-9]{12,64}",cid) is not None,"Unexpected IoT container identifier")
            c=decode(self.docker.run(["inspect","--type","container","--format",fmt,cid],30).encode())
            labels=c["labels"]; name=labels.get("com.docker.compose.service")
            require(labels.get("com.docker.compose.project")==_IOT_REAL_PROJECT and name in _IOT_REAL_CAPS and name not in seen,
                    "IoT project ownership drift")
            mem,cpu=_IOT_REAL_CAPS[name]
            require(c["image"]==images[name] and c["running"] is True and c["healthy"]=="healthy"
                    and c["privileged"] is False and c["mem"]==mem*1024*1024 and c["cpu"]==cpu*1000000
                    and c["pids"]=={"app":128,"mongo":256,"mosquitto":64}[name],
                    "IoT active service image, health or resource cap differs")
            seen.add(name)
        require(seen==set(_IOT_REAL_CAPS),"Expected exact active IoT real services")
        total_mem=1280+sum(x[0] for x in _IOT_REAL_CAPS.values())+old["reserve_mib"]
        total_cpu=1550+sum(x[1] for x in _IOT_REAL_CAPS.values())
        require(len(os.sched_getaffinity(0))*1000>=total_cpu,"Insufficient CPU for combined profile/IoT peak")
        require(self.mem()>=total_mem,"Insufficient available RAM for full profile peak, real IoT and reserve; no unverified credit")
'''


def guarded_bytes(old,release=APPROVED_RELEASE):
    if release not in REVIEWED_RELEASES: raise ValueError("Unreviewed IoT reservation release")
    # Journals serialize sorted JSON keys. Always render the authoritative
    # reviewed constant's insertion order, never a parsed dictionary repr.
    release=next(ref for ref in REVIEWED_RELEASES if ref==release)
    if hashlib.sha256(old).hexdigest()!=OLD_SHA:
        raise ValueError("Canonical control broker differs")
    s=old.decode("utf-8")
    marker="class Broker:\n"
    constants=("\n_IOT_REAL_PROJECT = "+repr(PROJECT)+"\n_IOT_REAL_RELEASE = "+repr(release)
               +"\n_IOT_REAL_CAPS = "+repr(CAPS)+"\n_IOT_REAL_MONGO = "+repr(MONGO)+"\n_IOT_REAL_MQTT = "+repr(MQTT)+"\n\n")
    if s.count(marker)!=1:
        raise ValueError("Unexpected Broker source")
    s=s.replace(marker,constants+marker)
    marker="    def handle(self,payload):\n"
    if s.count(marker)!=1:
        raise ValueError("Unexpected handle source")
    s=s.replace(marker,GUARD+"\n"+marker)
    marker='            op,app=r["op"],r["app"]\n'
    if s.count(marker)!=1:
        raise ValueError("Unexpected dispatch source")
    s=s.replace(marker,'            self.spec=policy(decode(read_small(self.root/"policy.json",self.uid)))\n'+marker)
    marker='            try: result=self.dispatch(r)\n'
    if s.count(marker)!=1:
        raise ValueError("Unexpected dispatch guard position")
    s=s.replace(marker,'            try:\n                self.iot_real_reservation(r)\n                result=self.dispatch(r)\n')
    out=s.encode("utf-8")
    compile(out,"guarded-broker.py","exec")
    return out


def verify_no_serve_processes(proc=Path("/proc"), timeout=30):
    """Wait for old fixed entrypoint processes to exit while caller holds lock.

    Only inspect root-owned processes' command line and match the exact fixed
    serve.py path, never print/persist process arguments. New process starts
    after atomic source replacement use new source; old ones are drained.
    """
    entry=b"/usr/local/lib/infra-control-v2/control_v2/serve.py"
    deadline=time.monotonic()+timeout
    while True:
        active=False
        for directory in proc.iterdir():
            if not directory.name.isdigit():
                continue
            try:
                # Nonroot processes cannot be a fixed sudo root broker.
                if directory.stat().st_uid!=0:
                    continue
                with (directory/"cmdline").open("rb") as stream:
                    args=stream.read(65536).split(b"\0")
            except (FileNotFoundError,ProcessLookupError):
                continue
            if entry in args:
                active=True
                break
        if not active: return
        if time.monotonic()>=deadline:
            raise ValueError("Existing control entry point may have loaded the previous broker; retry after it exits")
        time.sleep(.2)
