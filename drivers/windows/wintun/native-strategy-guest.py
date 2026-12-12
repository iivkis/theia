#!/usr/bin/env python3
"""Run one reviewed native strategy case on a disposable Windows guest.

The host/observer must independently establish private topology and readiness.
Do not reset recovery state, overwrite an existing policy, kill an unknown
owner, or publish application evidence until normal release has completed.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("native_ingress", HERE/"native-ingress-strategy.py")
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def review_digest(output, pattern):
    matches = re.findall(pattern, output, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("missing or ambiguous exact confirmation")
    return matches[0]


def check_ready(row, args):
    expected = {key: getattr(args, key) for key in
                ("run", "phase", "ingress", "strategy", "family", "name", "origin", "guest_source")}
    if (row.get("kind") != "ready" or any(row.get(k) != v for k,v in expected.items())
            or not re.fullmatch(r"[0-9a-f]{32}", row.get("capture",""))):
        raise ValueError("independent peer readiness belongs to another case")


def cli(args, *command, timeout=75):
    return subprocess.run([str(args.image), "anti-dpi", *command],
                          capture_output=True, text=True, timeout=timeout, check=True).stdout


def config_args(args, verb):
    return [verb, "--config", str(args.config)]


def reg_value(root, key, name):
    import winreg
    try:
        with winreg.OpenKey(root, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
            return winreg.QueryValueEx(handle, name)
    except FileNotFoundError:
        return None


def pending():
    import winreg
    return (reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TheiaAntiDpiMachineGuardV1", "RecoveryV1") is not None
            or reg_value(winreg.HKEY_CURRENT_USER, r"Software\Theia\WinInetProxyRecoveryV1", "OwnerTransactionV1") is not None)


def proxy_snapshot():
    # Query the real default LAN WinINet options, not a registry blob whose
    # serialization counter can change during otherwise exact restoration.
    from ctypes import wintypes as w
    class Value(ctypes.Union):
        _fields_ = [("number", w.DWORD), ("text", ctypes.c_void_p), ("time", w.FILETIME)]
    class Option(ctypes.Structure):
        _fields_ = [("id", w.DWORD), ("value", Value)]
    class Options(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("connection", ctypes.c_void_p),
                    ("count", w.DWORD), ("error", w.DWORD), ("options", ctypes.POINTER(Option))]
    query = ctypes.WinDLL("wininet", use_last_error=True).InternetQueryOptionW
    query.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.POINTER(w.DWORD)]
    query.restype = w.BOOL
    free = ctypes.WinDLL("kernel32").GlobalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    for flags in (10,1):
        fields = (Option*4)()
        for item, number in zip(fields, (flags,2,3,4)):
            item.id = number
        options = Options(ctypes.sizeof(Options), None, 4, 0, fields)
        length = w.DWORD(ctypes.sizeof(options))
        try:
            if query(None,75,ctypes.byref(options),ctypes.byref(length)) and not options.error:
                result = (fields[0].value.number, *(ctypes.wstring_at(item.value.text)
                          if item.value.text else "" for item in fields[1:]))
                if not 0 < result[0] <= 15:
                    raise ValueError("invalid native WinINet flags")
                return result
        finally:
            for item in fields[1:]:
                if item.value.text:
                    free(item.value.text)
    raise OSError("native WinINet query failed")


def machine_snapshot():
    # Only observations: no route, registry or service mutation.
    script = r"""
$ErrorActionPreference='Stop'
$service=Get-CimInstance Win32_Service -Filter "Name='TheiaAntiDpiOwner'"
if (!$service -or $service.State -ne 'Stopped' -or $service.ProcessId -ne 0 -or $service.StartMode -ne 'Manual') { throw 'Owner not stopped' }
if ((Get-Service BFE).Status -ne 'Running') { throw 'BFE unavailable' }
if (@(Get-NetAdapter -IncludeHidden | Where-Object Name -like 'Theia-*').Count) { throw 'Capture adapter remains' }
$rows=@(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface } | Sort-Object ifIndex | ForEach-Object {
    $i=$_.ifIndex
    [ordered]@{ index=$i; guid=$_.InterfaceGuid.ToString(); mac=$_.MacAddress
        dns=@(Get-DnsClientServerAddress -InterfaceIndex $i | Sort-Object AddressFamily | ForEach-Object { "$($_.AddressFamily):$($_.ServerAddresses -join ',')" })
        routes=@(Get-NetRoute -InterfaceIndex $i -PolicyStore ActiveStore | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | ForEach-Object { "$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
    }
})
if (!$rows.Count) { throw 'No physical fixture path' }
ConvertTo-Json -InputObject $rows -Depth 6 -Compress
"""
    result = subprocess.run([str(Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"),
                             "-NoProfile","-NonInteractive","-Command",script],
                            capture_output=True, text=True, timeout=20, check=True)
    return json.loads(result.stdout)


def wait_until(operation, seconds, child=None):
    deadline = time.monotonic()+seconds
    while True:
        if child is not None and child.poll() is not None:
            raise RuntimeError("proxy owner exited before readiness")
        try:
            return operation()
        except (subprocess.CalledProcessError, ValueError):
            if time.monotonic() >= deadline:
                raise TimeoutError("owner observation deadline") from None
        time.sleep(.2)


def release(args, instance, revision):
    # The exact live binding is checked again; never release another owner.
    if NATIVE.read_owner(args,revision) != instance:
        raise ValueError("owner changed before release")
    if args.ingress == "tun":
        preview = cli(args,"tun-disconnect")
        pin = review_digest(preview,r"tun-disconnect --confirm ([0-9a-f]{64})(?:\r?$)")
        cli(args,"tun-disconnect","--confirm",pin)
    else:
        cli(args,*config_args(args,"disconnect"),"--instance",instance,
            "--revision",str(revision),"--policy",args.policy_sha256)


def stage_policy(args, candidate, previous):
    """Replace only the exact stopped lab's protected policy contents.

    Exclusive handle; no reparse point/hardlink, no ACL replacement and no
    recovery reset. A failed write aborts the case, never resumes Connect.
    """
    import msvcrt
    from ctypes import wintypes as w
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    create=kernel.CreateFileW
    create.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,ctypes.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
    create.restype=w.HANDLE
    close=kernel.CloseHandle
    close.argtypes=[w.HANDLE]
    close.restype=w.BOOL
    handle=create(str(args.config),0xc0000000,0,None,3,0x00200000,None)
    if handle==ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY)
    except BaseException:
        close(handle)
        raise
    with os.fdopen(fd,"r+b") as output:
        st=os.fstat(output.fileno())
        if st.st_nlink!=1 or st.st_file_attributes&0x400 or st.st_size>1024*1024:
            raise ValueError("unsafe protected config handle")
        old=output.read()
        if NATIVE.digest(old)!=previous:
            raise ValueError("protected config changed since reviewed case")
        before=tomllib.loads(old.decode("utf-8"))["anti_dpi"]
        after=tomllib.loads(candidate.decode("utf-8"))["anti_dpi"]
        if before["id"]!=after["id"] or before["revision"]>=after["revision"]:
            raise ValueError("candidate must keep policy identity and advance revision")
        output.seek(0)
        output.write(candidate)
        output.truncate()
        output.flush()
        os.fsync(output.fileno())
    if args.config.read_bytes()!=candidate:
        raise RuntimeError("protected config write verification failed")


def run(args):
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS","").lower()=="true":
        raise RuntimeError("run only in the explicitly isolated disposable Windows guest")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("use the dedicated guest administrator session")
    for value in (args.sha256,args.policy_sha256):
        if not re.fullmatch(r"[0-9a-f]{64}",value):
            raise ValueError("invalid reviewed digest")
    if args.image.name.lower()!="theia-client.exe" or NATIVE.digest(args.image.read_bytes())!=args.sha256:
        raise ValueError("wrong client executable")
    if not args.config.is_absolute() or not args.image.is_absolute() or not args.directory.is_absolute():
        raise ValueError("absolute guest paths required")
    if args.ingress=="tun":
        root=Path(os.environ["ProgramFiles"])/"TheiaAntiDpi"
        if args.config.resolve()!= (root/"anti-dpi.toml").resolve() or args.image.resolve()!= (root/"theia-client.exe").resolve():
            raise ValueError("TUN requires exact installed policy and image")
    if not re.fullmatch(r"[0-9a-f]{32}",args.run) or args.run not in args.name.split("."):
        raise ValueError("invalid native case run identity")
    if args.ready.stat().st_size>16384:
        raise ValueError("oversized readiness evidence")
    ready = json.loads(args.ready.read_text(encoding="utf-8"))
    check_ready(ready,args)
    if bool(args.candidate)!=bool(args.previous_config_sha256):
        raise ValueError("candidate and previous config digest must be supplied together")
    if args.candidate and (args.ingress!="tun" or not args.publish
            or not re.fullmatch(r"[0-9a-f]{64}",args.previous_config_sha256)):
        raise ValueError("only reviewed TUN publication permits staging")
    config_source=args.candidate or args.config
    if config_source.stat().st_size>1024*1024:
        raise ValueError("oversized config")
    config_bytes=config_source.read_bytes()
    if len(config_bytes)>1024*1024:
        raise ValueError("oversized config")
    revision,resolver,bootstrap=NATIVE.policy_scope(tomllib.loads(config_bytes.decode("utf-8")),args.name,
                                     args.ingress,args.phase,args.strategy,args.http_port,args.socks_port)
    if (ready.get("sha256")!=args.sha256 or ready.get("resolver")!=resolver
            or ready.get("resolver_bootstrap")!=bootstrap):
        raise ValueError("reviewed guest resolver or image differs from independent readiness")
    if pending():
        raise RuntimeError("recovery pending; refusing to mutate or recover it")
    before_proxy=proxy_snapshot()
    before_machine=machine_snapshot()
    # Dedicated clean lab: no active PAC/WPAD or proxy before a case. Do not
    # mutate user settings to make this prerequisite true.
    if before_proxy[0]!=1 or before_proxy[3]:
        raise ValueError("clean direct-only WinINet baseline required")
    args.directory.mkdir(parents=True,exist_ok=False)
    args.log=args.directory/"application.pending.json"
    if args.candidate:
        # Validate/preview the candidate before changing the installed file.
        preview=cli(args,args.publish,"--config",str(args.candidate))
        if review_digest(preview,r"^Confirm policy SHA256=([0-9a-f]{64})\r?$")!=args.policy_sha256:
            raise ValueError("candidate digest differs from reviewed case")
        if pending():
            raise RuntimeError("recovery state changed before staging")
        stage_policy(args,config_bytes,args.previous_config_sha256)
    if args.publish:
        command=config_args(args,args.publish)
        pin=review_digest(cli(args,*command),r"^Confirm policy SHA256=([0-9a-f]{64})\r?$")
        if pin!=args.policy_sha256:
            raise ValueError("publication digest differs from reviewed case")
        cli(args,*command,"--confirm",pin)
    command=config_args(args,"connect")
    pin=review_digest(cli(args,*command),r"^Confirm policy SHA256=([0-9a-f]{64})\r?$")
    if pin!=args.policy_sha256 or args.config.read_bytes()!=config_bytes or pending():
        raise ValueError("policy or recovery state changed before connect")
    child=None
    instance=None
    failure=None
    try:
        if args.ingress=="tun":
            cli(args,*command,"--confirm",pin)
        else:
            with (args.directory/"owner.log").open("xb") as output:
                child=subprocess.Popen([str(args.image),"anti-dpi",*command,"--confirm",pin],
                                       stdout=output,stderr=subprocess.STDOUT)
        instance=wait_until(lambda: NATIVE.read_owner(args,revision),25,child)
        # Separate application process: actual product ingress, bounded even
        # if a native DNS API or socket blocks.
        app=[sys.executable,str(HERE/"native-ingress-strategy.py"),"app","--isolated-fixture"]
        for key in ("run","phase","ingress","strategy","family","name","origin","guest_source",
                    "image","config","policy_sha256","sha256","ca","log","http_port","socks_port"):
            app.extend(["--"+key.replace("_","-"),str(getattr(args,key))])
        subprocess.run(app,timeout=90,check=True)
    except BaseException as error:
        failure=error
    finally:
        if instance is not None:
            release(args,instance,revision)
            if child is not None and child.wait(timeout=30)!=0:
                raise RuntimeError("proxy owner did not exit successfully")
            wait_until(machine_snapshot,30)
        # Unknown startup outcome is deliberately not recovered or killed.
        # This leaves a disposable guest quarantined for explicit review.
    if failure is not None:
        raise failure
    if (pending() or proxy_snapshot()!=before_proxy or machine_snapshot()!=before_machine
            or args.config.read_bytes()!=config_bytes or NATIVE.digest(args.image.read_bytes())!=args.sha256):
        raise RuntimeError("normal release did not restore exact observed baseline")
    row=json.loads(args.log.read_text(encoding="utf-8"))
    if row.get("instance")!=instance or row.get("policy_sha256")!=pin or row.get("revision")!=revision:
        raise ValueError("application evidence not bound to released owner")
    # Only this file is handed to the independent peer-suite. Failure logs
    # remain in the fresh case directory, but never become success evidence.
    row.update(peer_capture=ready["capture"],owner_released=True)
    evidence=args.directory/"app.pending.json"
    with evidence.open("x",encoding="utf-8") as output:
        json.dump(row,output,separators=(",",":"))
        output.write("\n")
    evidence.rename(args.directory/"app.json")
    print("NATIVE_GUEST_CASE_RELEASED",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture",required=True,action="store_true")
    for key in ("run","name","origin","guest-source","sha256","policy-sha256"):
        parser.add_argument("--"+key,required=True)
    for key in ("image","config","ca","directory","ready"):
        parser.add_argument("--"+key,required=True,type=Path)
    parser.add_argument("--ingress",choices=("proxy","tun"),required=True)
    parser.add_argument("--phase",choices=("direct","modify"),required=True)
    parser.add_argument("--strategy",choices=NATIVE.STRATEGIES,required=True)
    parser.add_argument("--family",choices=(4,6),type=int,required=True)
    parser.add_argument("--publish",choices=("enroll","apply"))
    parser.add_argument("--candidate",type=Path)
    parser.add_argument("--previous-config-sha256")
    parser.add_argument("--http-port",type=int,default=8080)
    parser.add_argument("--socks-port",type=int,default=1080)
    run(parser.parse_args())


if __name__=="__main__":
    main()
