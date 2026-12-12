#!/usr/bin/env python3
"""Generate a fresh offline fixture CA and exact-name server certificates."""
import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


def generate(directory, names):
    if (not 1 <= len(names) <= 64 or len(set(names)) != len(names)
            or any(not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+fixture\.example\.org", name)
                   or len(name) > 253 for name in names)):
        raise ValueError("unique canonical names below fixture.example.org required")
    directory = directory.resolve()
    os.umask(0o077)
    directory.mkdir(mode=0o700, exist_ok=False)

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "3", "-subj", "/CN=Theia isolated fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    records = {}
    for index, name in enumerate(names, 1):
        key, cert, csr, ext = (f"{name}.{suffix}" for suffix in ("key", "pem", "csr", "ext"))
        (directory / ext).write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{name}\n", encoding="ascii")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=fixture server", "-keyout", key, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", str(index), "-days", "2", "-sha256", "-extfile", ext, "-out", cert)
        openssl("verify", "-purpose", "sslserver", "-verify_hostname", name, "-CAfile", "ca.pem", cert)
        (directory / csr).unlink()
        (directory / ext).unlink()
        records[name] = {"cert": str(directory / cert), "key": str(directory / key),
                         "sha256": hashlib.sha256((directory / cert).read_bytes()).hexdigest()}
    # No trust-store mutation. Only ca.pem is transferred to Windows.
    # Do not keep a signing key once all leaves are issued.
    (directory / "ca.key").unlink()
    manifest = {"schema": 1, "ca": str(directory / "ca.pem"),
                "ca_sha256": hashlib.sha256((directory / "ca.pem").read_bytes()).hexdigest(),
                "servers": records}
    with (directory / "pki.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2)
        stream.write("\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--name", action="append", required=True)
    args = parser.parse_args()
    generate(args.directory, args.name)


if __name__ == "__main__":
    main()
