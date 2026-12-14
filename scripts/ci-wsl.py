#!/usr/bin/env python3
"""Bounded WSL2 provisioning for the disposable native Windows CI runner."""
import os
import re
import subprocess
import sys
import tempfile
import time

DISTRO = "Ubuntu-24.04"
BUDGET = 145.0


def registered_version():
    # Lxss is the local per-user registration authority, not localized
    # wsl.exe listing text. A duplicate exact name is ambiguous.
    import winreg
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                              r"Software\Microsoft\Windows\CurrentVersion\Lxss")
    except FileNotFoundError:
        return None
    with root:
        versions = []
        for index in range(winreg.QueryInfoKey(root)[0]):
            with winreg.OpenKey(root, winreg.EnumKey(root, index)) as key:
                try:
                    name, kind = winreg.QueryValueEx(key, "DistributionName")
                except FileNotFoundError:
                    continue
                if name != DISTRO:
                    continue
                version, version_kind = winreg.QueryValueEx(key, "Version")
                if kind != winreg.REG_SZ or version_kind != winreg.REG_DWORD:
                    raise ValueError("invalid WSL registration metadata")
                versions.append(version)
    if len(versions) > 1:
        raise ValueError("ambiguous Ubuntu registration")
    return versions[0] if versions else None


def run_without_pipes(args, *, stdin, stdout, stderr, timeout, check, run=subprocess.run):
    # On Windows subprocess.run with PIPE can wait on inherited pipe
    # writers after killing a timed-out wsl.exe. Use disposable files
    # instead: process completion never depends on pipe EOF from a child.
    # Preserve the same timeout and bounded diagnostic output.
    if stdout != subprocess.PIPE or stderr != subprocess.PIPE:
        raise ValueError("unexpected WSL capture contract")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = run(args, stdin=stdin, stdout=out, stderr=err,
                     timeout=timeout, check=check)
        out.seek(0)
        err.seek(0)
        captured_out = out.read(65537)
        captured_err = err.read(65537)
        if len(captured_out) > 65536 or len(captured_err) > 65536:
            raise ValueError("WSL output exceeded diagnostic bound")
        return subprocess.CompletedProcess(args, result.returncode,
                                           captured_out, captured_err)


def provision(registration=registered_version, execute=run_without_pipes, clock=time.monotonic):
    deadline = clock() + BUDGET

    def call(phase, args, limit, allowed=(0,)):
        remaining = deadline - clock()
        if remaining <= 0:
            raise ValueError("WSL provisioning budget exhausted")
        timeout = min(limit, remaining)
        start = clock()
        print(f"WSL {phase}: start (limit {timeout:.1f}s)", flush=True)
        try:
            result = execute(["wsl.exe", *args], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            raise ValueError(f"WSL {phase} timed out") from None
        print(f"WSL {phase}: exit {result.returncode} in {clock() - start:.1f}s", flush=True)
        if result.returncode not in allowed:
            # Print only numeric HRESULTs, never localized output, paths,
            # account names or URLs. A failed install remains terminal.
            codes = set()
            for data in (result.stdout, result.stderr):
                if not data:
                    continue
                for encoding in ("utf-8", "utf-16-le"):
                    decoded = data[:65536].decode(encoding, errors="replace")
                    codes.update(code.upper() for code in re.findall(
                        r"(?i)\b0x[0-9a-f]{8}\b", decoded))
            if codes:
                print(f"WSL {phase}: HRESULTs {','.join(sorted(codes)[:8])}", flush=True)
            raise ValueError(f"WSL {phase} failed (exit {result.returncode})")
        return result

    def guest(phase, args, limit=15, allowed=(0,)):
        return call(phase, ["--distribution", DISTRO, "--user", "root", "--", *args],
                    limit, allowed)

    version = registration()
    fresh_install = version is None
    if fresh_install:
        # Use the installed WSL CLI and online distro source, not Store UI.
        # Do not retry an installation that may have partially registered.
        call("default-version", ["--set-default-version", "2"], 10)
        call("install", ["--install", "--distribution", DISTRO,
                         "--web-download", "--no-launch"], 100)
    elif version != 2:
        raise ValueError("existing Ubuntu registration is not WSL2")

    def output(result):
        return result.stdout.decode("utf-8", "strict").strip()

    # Start directly as root, with stdin closed, never interactively create
    # an account. No other distribution is modified or unregistered.
    # A fresh distribution must initialize its filesystem and boot the VM.
    # The observed first boot exceeded 20s; allow more time within the same
    # absolute provisioning deadline. Never retry a timed-out launch.
    kernel = output(guest("kernel", ["uname", "-s"], 45 if fresh_install else 20))
    version = registration()
    release = output(guest("kernel-release", ["uname", "-r"]))
    if version != 2 or kernel != "Linux" or "wsl2" not in release.lower():
        raise ValueError("separate WSL2 Linux kernel not proven")
    os_release = output(guest("distribution", ["cat", "/etc/os-release"]))
    fields = dict(line.split("=", 1) for line in os_release.splitlines() if "=" in line)
    if fields.get("ID", "").strip('"') != "ubuntu" or fields.get("VERSION_ID", "").strip('"') != "24.04":
        raise ValueError("unexpected guest distribution")

    missing = []
    for package in ("python3", "openssl"):
        result = guest("dependency-" + package, ["test", "-x", "/usr/bin/" + package],
                       allowed=(0, 1))
        if result.returncode == 1:
            missing.append(package)
    if missing:
        guest("apt-update", ["apt-get", "update", "-o", "APT::Update::Error-Mode=any"], 30)
        guest("apt-install", ["apt-get", "install", "--yes",
                              "--no-install-recommends", "python3", "openssl"], 30)
    guest("python-version", ["python3", "-c", "import sys; assert sys.version_info >= (3, 10)"])
    guest("openssl-version", ["openssl", "version"])
    print("Verified Ubuntu 24.04, WSL2 kernel and native guest dependencies", flush=True)


if __name__ == "__main__":
    try:
        if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true":
            raise ValueError("disposable native Windows CI runner required")
        provision()
    except (OSError, ValueError, UnicodeError) as error:
        sys.exit(f"WSL provisioning rejected: {error}")
