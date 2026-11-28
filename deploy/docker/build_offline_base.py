"""Build a minimal Python base image without any registry access (air-gapped builds).

The standard ``Dockerfile`` starts from ``python:3.13-slim`` and installs dependencies from
PyPI. Where neither Docker Hub nor PyPI is reachable, this script builds an equivalent base
from the Python already installed on the build host:

1. Start the real Aegis server, exercise its endpoints, and record every module it loads.
2. Copy the interpreter, the stdlib, and only the third-party packages that were loaded
   (with their dist-info metadata, needed for entry points).
3. Copy every shared library those binaries link against (found with ``ldd``).
4. Add a non-root user, CA certificates, and a tiny shell, then ``docker import`` the tree.

Usage:  python3 deploy/docker/build_offline_base.py [--tag aegis/python-base:3.13]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = Path(sys.prefix)
VER = f"python{sys.version_info.major}.{sys.version_info.minor}"
STDLIB = PREFIX / "lib" / VER
SITE = STDLIB / "site-packages"  # where packages go in the image
# every site directory the host interpreter searches (system, /usr/local, user site)
SITE_DIRS = sorted(
    {Path(x).resolve() for x in sys.path if x.endswith(("site-packages", "dist-packages")) and Path(x).is_dir()}
)
STDLIB_SKIP = {
    "site-packages",
    "dist-packages",
    "test",
    "idlelib",
    "tkinter",
    "turtledemo",
    "ensurepip",
    "lib2to3",
    "__phello__",
}

PROBE = r"""
import json, os, sys, threading, time, urllib.request
os.environ.update(AEGIS_STORE_URL="sqlite:///" + sys.argv[1], AEGIS_API_KEYS="probe:k", AEGIS_JSON_LOGS="true",
                  AEGIS_POLICY_PATH=sys.argv[2])
import uvicorn
from aegis.gateway.app import create_app
cfg = uvicorn.Config(create_app(), host="127.0.0.1", port=int(sys.argv[3]), log_config=None)
srv = uvicorn.Server(cfg)
threading.Thread(target=srv.run, daemon=True).start()
base = f"http://127.0.0.1:{sys.argv[3]}"
for _ in range(100):
    try:
        urllib.request.urlopen(base + "/readyz"); break
    except Exception:
        time.sleep(0.1)
def call(path, body=None, extra=None):
    h = {"x-api-key": "k", "content-type": "application/json", **(extra or {})}
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers=h)
    return urllib.request.urlopen(req).read()
run = json.loads(call("/v1/runs", {"request": "Email me the agenda of my meetings on 2026-12-03."}))
call(f"/v1/runs/{run['id']}/stream"); call(f"/v1/runs/{run['id']}/replay"); call("/metrics"); call("/v1/policy")
call("/v1/policy/evaluate", {"tool": "send_money", "args": {"iban": {"value": "x"}, "amount": {"value": 1}, "note": {"value": "n"}}})
call("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
     "capabilities": {}, "clientInfo": {"name": "probe", "version": "0"}}}, {"accept": "application/json, text/event-stream"})
import aegis.cli, aegis.redteam.bench, aegis.store.postgres  # noqa: F401  (CLI paths)
srv.should_exit = True
time.sleep(0.5)
print(json.dumps(sorted({m.__file__ for m in list(sys.modules.values()) if getattr(m, "__file__", None)})))
"""


def loaded_files() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        out = subprocess.run(
            [sys.executable, "-c", PROBE, f"{tmp}/probe.db", str(ROOT / "policies/default.yaml"), "18765"],
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            capture_output=True,
            text=True,
            check=True,
        )
    return json.loads(out.stdout.strip().splitlines()[-1])


def third_party_roots(files: list[str]) -> dict[str, Path]:
    """Top-level package or module name -> the site directory it was loaded from."""
    roots: dict[str, Path] = {}
    for f in files:
        p = Path(f).resolve()
        for base in SITE_DIRS:
            if base in p.parents:
                roots.setdefault(p.relative_to(base).parts[0], base)
                break
    return roots


def dist_infos(roots: dict[str, Path]) -> dict[str, Path]:
    import importlib.metadata as md

    names = {r.removesuffix(".py").split(".")[0] for r in roots}
    out: dict[str, Path] = {}
    for top, dists in md.packages_distributions().items():
        if top not in names:
            continue
        for d in dists:
            path = getattr(md.distribution(d), "_path", None)
            if path is not None and Path(path).resolve().parent == roots.get(top, roots.get(top + ".py")):
                out[Path(path).name] = Path(path).resolve().parent
    return out


def copy(src: Path, rootfs: Path) -> None:
    # resolve parent directories so merged-/usr hosts (/lib -> usr/lib) map to one real location
    dst = rootfs / src.parent.resolve().relative_to("/") / src.name
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(
            src,
            dst,
            symlinks=True,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "test"),
        )
    elif not dst.exists():
        shutil.copy2(src, dst, follow_symlinks=False)
        if src.is_symlink():
            copy(src.resolve(), rootfs)


def shared_libs(binaries: list[Path]) -> set[Path]:
    libs: set[Path] = set()
    for b in binaries:
        res = subprocess.run(["ldd", str(b)], capture_output=True, text=True)
        for line in res.stdout.splitlines():
            parts = line.split("=>")
            path = (parts[1] if len(parts) == 2 else parts[0]).strip().split(" (")[0].strip()
            if path.startswith("/"):
                libs.add(Path(path))
    return libs


def build(rootfs: Path) -> dict[str, int]:
    # merged-/usr layout, as on current Debian and Ubuntu
    for d in ("lib", "lib64", "bin", "sbin"):
        (rootfs / "usr" / d).mkdir(parents=True, exist_ok=True)
        (rootfs / d).symlink_to(f"usr/{d}")
    files = loaded_files()
    roots = third_party_roots(files)
    infos = dist_infos(roots)
    # interpreter + stdlib
    for exe in (PREFIX / "bin" / VER, PREFIX / "bin" / "python3"):
        copy(exe, rootfs)
    for entry in STDLIB.iterdir():
        if entry.name not in STDLIB_SKIP:
            copy(entry, rootfs)
    site_dst = rootfs / SITE.relative_to("/")  # one canonical site-packages in the image
    site_dst.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "test")
    for name, base in sorted({**roots, **infos}.items()):
        src = base / name
        if src.is_dir():
            shutil.copytree(src, site_dst / name, symlinks=False, dirs_exist_ok=True, ignore=ignore)
        else:
            shutil.copy2(src, site_dst / name)
    # shared libraries for the interpreter and every extension module
    so_files = [p for p in rootfs.rglob("*.so*") if p.is_file()]
    binaries = [PREFIX / "bin" / VER, Path("/bin/dash"), *so_files]
    for lib in shared_libs(binaries):
        copy(lib, rootfs)
    copy(Path("/bin/dash"), rootfs)
    (rootfs / "bin/sh").symlink_to("dash")
    # minimal /etc, CA bundle, tmp, data dir
    etc = rootfs / "etc"
    etc.mkdir(exist_ok=True)
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\naegis:x:10001:10001:aegis:/nonexistent:/usr/sbin/nologin\n"
    )
    (etc / "group").write_text("root:x:0:\naegis:x:10001:\n")
    (etc / "nsswitch.conf").write_text("hosts: files dns\n")
    (etc / "hosts").write_text("127.0.0.1 localhost\n")
    ca = Path("/etc/ssl/certs/ca-certificates.crt")
    if ca.exists():
        copy(ca, rootfs)
    for d in ("tmp", "data"):
        (rootfs / d).mkdir(exist_ok=True)
        os.chmod(rootfs / d, 0o1777 if d == "tmp" else 0o755)
    os.chown(rootfs / "data", 10001, 10001)
    return {"third_party_packages": len(roots), "dist_infos": len(infos), "shared_libs": len(shared_libs(binaries))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="aegis/python-base:3.13")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rootfs = Path(tmp) / "rootfs"
        rootfs.mkdir()
        stats = build(rootfs)
        tar_path = Path(tmp) / "rootfs.tar"
        with tarfile.open(tar_path, "w") as t:
            t.add(rootfs, arcname=".")
        subprocess.run(
            [
                "docker",
                "import",
                "--change",
                "ENV PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
                "--change",
                'CMD ["python3"]',
                str(tar_path),
                a.tag,
            ],
            check=True,
        )
        print(json.dumps({"tag": a.tag, **stats}))


if __name__ == "__main__":
    main()
