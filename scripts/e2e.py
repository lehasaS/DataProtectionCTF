#!/usr/bin/env python3
"""End-to-end smoke test for THM.CookieLab.

This is a developer tool to validate:
- server starts
- key leak endpoint works
- Identity + Antiforgery + App.Profile cookies are DP blobs
- cookie key IDs exist in leaked key ring
- /Profile deserializes benign blob
- corrupt App.Profile triggers the support hint
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

try:
    import requests
except Exception as exc:  # pragma: no cover
    raise SystemExit(
        "Missing Python dependency 'requests'. Install it with: pip3 install requests"
    ) from exc


DP_MAGIC = b"\x09\xf0\xc9\xf0"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> None:
    p = subprocess.run(cmd, cwd=str(cwd), env=env)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}")


def _extract_hidden_inputs(html: str) -> dict[str, str]:
    hidden: dict[str, str] = {}
    for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, flags=re.IGNORECASE):
        tag = m.group(0)
        nm = re.search(r'name="([^"]+)"', tag)
        if not nm:
            continue
        name = nm.group(1)
        vm = re.search(r'value="([^"]*)"', tag)
        hidden[name] = vm.group(1) if vm else ""
    return hidden


def _b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


def _dp_kid_from_cookie(cookie_value: str) -> str:
    raw = _b64url_decode(cookie_value)
    magic = raw[:4]
    if magic != DP_MAGIC:
        raise AssertionError(f"DP magic mismatch: {magic.hex()}")

    # DataProtection key id is a GUID stored little-endian in the header.
    return str(uuid.UUID(bytes_le=raw[4:20]))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5055, help="HTTP port to bind (default: 5055, use 0 for auto)")
    ap.add_argument("--no-build", action="store_true", help="Skip restore/build")
    ap.add_argument("--keep-log", action="store_true", help="Do not delete the server log on success")
    args = ap.parse_args(argv)

    root = _repo_root()
    out_dir = root / ".e2e"
    out_dir.mkdir(exist_ok=True)

    port = args.port if args.port != 0 else _pick_free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    env.update(
        {
            "HOME": "/tmp",
            "DOTNET_CLI_HOME": "/tmp",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
            "ASPNETCORE_URLS": f"http://127.0.0.1:{port}",
            "ASPNETCORE_ENVIRONMENT": "Development",
            "DP_KEYS_PATH": str(root / "dp-keys"),
            "CTF_FLAG_PATH": str(root / "flag.txt"),
            "NUGET_PACKAGES": str(root / ".nuget" / "packages"),
        }
    )

    if not args.no_build:
        (root / ".nuget" / "packages").mkdir(parents=True, exist_ok=True)
        _run(["dotnet", "restore", "DataProtectionCTF.csproj"], cwd=root, env=env)
        _run(["dotnet", "build", "DataProtectionCTF.csproj", "-c", "Release", "--no-restore"], cwd=root, env=env)

    dll_path = root / "bin" / "Release" / "net6.0" / "DataProtectionCTF.dll"
    if not dll_path.exists():
        raise SystemExit(f"Missing build output: {dll_path} (run: dotnet build -c Release)")

    log_path = out_dir / "server.log"

    print(f"[e2e] base_url={base_url}")
    print(f"[e2e] starting server -> {log_path}")

    with log_path.open("w", encoding="utf-8") as logf:
        proc = subprocess.Popen(
            ["dotnet", str(dll_path)],
            cwd=str(root),
            env=env,
            stdout=logf,
            stderr=subprocess.STDOUT,
        )

        try:
            # Wait for readiness
            deadline = time.time() + 45
            last_err: Exception | None = None
            while time.time() < deadline:
                try:
                    r = requests.get(base_url + "/robots.txt", timeout=2)
                    if r.status_code == 200:
                        break
                except Exception as exc:
                    last_err = exc
                time.sleep(0.4)
            else:
                raise RuntimeError(f"server did not become ready (last error: {last_err})")

            # 1) robots
            r = requests.get(base_url + "/robots.txt", timeout=5)
            assert r.status_code == 200
            assert "Disallow: /.well-known/" in r.text

            # 2) security.txt decoy
            r = requests.get(base_url + "/.well-known/security.txt", timeout=5)
            assert r.status_code == 200
            assert "Contact:" in r.text

            # 3) keybase leak
            r = requests.get(base_url + "/.well-known/keybase.txt", timeout=5)
            assert r.status_code == 200
            keybase_text = r.text
            key_ids = re.findall(r'<key id="([0-9a-fA-F-]{36})"', keybase_text)
            assert key_ids, "keybase had no <key id=...> entries"

            # 4) home
            r = requests.get(base_url + "/", timeout=5)
            assert r.status_code == 200
            assert "Cookie Cryptography Lab" in r.text

            # 5) register + cookies
            s = requests.Session()

            reg_url = base_url + "/Identity/Account/Register"
            r = s.get(reg_url, timeout=10)
            assert r.status_code == 200
            form = _extract_hidden_inputs(r.text)
            assert "__RequestVerificationToken" in form

            stamp = int(time.time() * 1000)
            email = f"operator{stamp}@cookie.lab"
            password = f"thm{stamp}!"  # >=6 chars

            form.update(
                {
                    "Input.Email": email,
                    "Input.Password": password,
                    "Input.ConfirmPassword": password,
                }
            )

            r = s.post(reg_url, data=form, timeout=15, allow_redirects=False)
            assert r.status_code in (302, 303)

            identity_cookie = s.cookies.get(".AspNetCore.Identity.Application")
            assert identity_cookie, "Identity cookie missing"

            antiforgery_cookie_name = next(
                (c.name for c in s.cookies if c.name.startswith(".AspNetCore.Antiforgery.")),
                None,
            )
            assert antiforgery_cookie_name, "Antiforgery cookie missing"

            # 6) profile (creates App.Profile)
            prof_url = base_url + "/Profile"
            r = s.get(prof_url, timeout=15)
            assert r.status_code == 200
            assert "Deserializer Runtime" in r.text
            assert "Profile state object loaded from serialized blob." in r.text

            app_profile_cookie = next((c for c in s.cookies if c.name == "App.Profile"), None)
            assert app_profile_cookie is not None, "App.Profile cookie missing"

            # 7) cookie fingerprints and shared kid
            kids = {}
            kids["Identity"] = _dp_kid_from_cookie(identity_cookie)
            kids["Antiforgery"] = _dp_kid_from_cookie(s.cookies.get(antiforgery_cookie_name))
            kids["App.Profile"] = _dp_kid_from_cookie(app_profile_cookie.value)

            for label, kid in kids.items():
                assert any(k.lower() == kid.lower() for k in key_ids), f"{label} kid not in keybase: {kid}"

            assert len(set(kids.values())) == 1, f"cookies did not share the same key id: {kids}"

            # 8) corrupt App.Profile triggers hint
            s2 = requests.Session()
            for c in s.cookies:
                s2.cookies.set_cookie(c)

            s2.cookies.set(
                "App.Profile",
                "AAAA",
                domain=app_profile_cookie.domain,
                path=app_profile_cookie.path,
            )

            r = s2.get(prof_url, timeout=15)
            assert r.status_code == 200
            assert "Profile settings corrupted. Support may need key export." in r.text

            print("[e2e] PASS")

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()

    if not args.keep_log:
        try:
            log_path.unlink(missing_ok=True)
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except AssertionError as exc:
        print(f"[e2e] FAIL: {exc}")
        print("[e2e] See .e2e/server.log")
        raise
