"""Local owner-side setup & restore CLI for Sally VPN (age keys, Google Drive OAuth, restore).

Run locally on the owner's computer; private age keys and Google credentials never leave the host.
Usage:
    python -m vps_bot.cli age-keygen --out owner.agekey
    python -m vps_bot.cli age-verify age1...
    python -m vps_bot.cli google-auth --client-secrets client_secret.json --out google-user.json
    python -m vps_bot.cli drive-check --oauth google-user.json --folder <FOLDER_ID>
    python -m vps_bot.cli restore --input archive.tar.gz.age --key owner.agekey --dest ./restored
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import http.server
import json
import os
import re
import secrets
import sqlite3
import sys
import tarfile
import tempfile
import urllib.parse
import warnings
import webbrowser
from pathlib import Path

import httpx
import pyrage
import pyzipper
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

DRIVE_SCOPES = ["https://www.googleapis.com/auth/drive.file"]


def age_keygen(out_path: Path, force: bool = False) -> str:
    """Generate an X25519 age keypair, save private key locally, return public recipient."""
    if out_path.exists() and not force:
        raise FileExistsError(f"Key file already exists: {out_path} (use --force to overwrite)")
    identity = pyrage.x25519.Identity.generate()
    public = str(identity.to_public())
    out_path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        f"# Sally VPN private age key — KEEP OFFLINE ON OWNER DEVICE ONLY\n"
        f"# public key: {public}\n"
        f"{identity}\n"
    )
    out_path.write_text(content, encoding="utf-8", newline="\n")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return public


def age_verify(recipient: str) -> str:
    """Validate a public X25519 age recipient string."""
    parsed = pyrage.x25519.Recipient.from_str(recipient.strip())
    return str(parsed)


def load_age_identity(key_path: Path) -> pyrage.x25519.Identity:
    for raw in key_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            return pyrage.x25519.Identity.from_str(line)
    raise ValueError(f"No age secret key found in {key_path}")


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def build_oauth_url(
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    auth_uri: str = "https://accounts.google.com/o/oauth2/auth",
    scopes: list[str] | None = None,
) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes or DRIVE_SCOPES),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return auth_uri + "?" + urllib.parse.urlencode(params)


def exchange_oauth_code(
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    token_uri: str = "https://oauth2.googleapis.com/token",
    transport=None,
) -> dict:
    with httpx.Client(timeout=20, transport=transport, trust_env=False) as http:
        resp = http.post(
            token_uri,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )
        resp.raise_for_status()
        token_data = resp.json()
    refresh_token = token_data.get("refresh_token")
    if not refresh_token:
        raise RuntimeError(
            "Google did not return a refresh_token. Revoke previous app access or re-run with prompt=consent."
        )
    return {
        "type": "authorized_user",
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "token_uri": token_uri,
        "scopes": DRIVE_SCOPES,
    }


def google_auth(
    client_secrets_path: Path,
    out_path: Path,
    open_browser: bool = True,
    timeout_seconds: int = 180,
) -> Path:
    """Run local loopback OAuth2 PKCE flow in browser and save authorized_user JSON."""
    raw = json.loads(client_secrets_path.read_text(encoding="utf-8"))
    cfg = raw.get("installed") or raw.get("web") or raw
    client_id = cfg["client_id"]
    client_secret = cfg["client_secret"]
    auth_uri = cfg.get("auth_uri", "https://accounts.google.com/o/oauth2/auth")
    token_uri = cfg.get("token_uri", "https://oauth2.googleapis.com/token")

    state = secrets.token_urlsafe(24)
    verifier, challenge = _pkce_pair()
    captured: dict[str, str | None] = {"code": None, "error": None}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("state", [""])[0] != state:
                captured["error"] = "OAuth state mismatch"
                body = b"OAuth state mismatch. You can close this tab."
                self.send_response(400)
            elif "error" in qs:
                captured["error"] = qs["error"][0]
                body = b"Authorization denied. You can close this tab."
                self.send_response(400)
            elif "code" in qs:
                captured["code"] = qs["code"][0]
                body = b"Sally VPN Google Drive authorization complete. You can close this tab."
                self.send_response(200)
            else:
                captured["error"] = "Missing authorization code"
                body = b"Missing code."
                self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
    server.timeout = timeout_seconds
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    auth_url = build_oauth_url(client_id, redirect_uri, state, challenge, auth_uri=auth_uri)

    print("Open this URL in your browser to authorize Google Drive:")
    print(auth_url)
    if open_browser:
        webbrowser.open(auth_url)

    try:
        server.handle_request()
    finally:
        server.server_close()

    if captured["error"]:
        raise RuntimeError(f"OAuth failed: {captured['error']}")
    if not captured["code"]:
        raise TimeoutError("Timed out waiting for OAuth callback")

    authorized = exchange_oauth_code(
        client_id=client_id,
        client_secret=client_secret,
        code=captured["code"],
        redirect_uri=redirect_uri,
        code_verifier=verifier,
        token_uri=token_uri,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(authorized, indent=2) + "\n", encoding="utf-8", newline="\n")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return out_path


def drive_check(oauth_path: Path, folder_id: str) -> dict:
    """Verify Google Drive credentials and target folder accessibility."""
    creds = Credentials.from_authorized_user_file(str(oauth_path))
    with build("drive", "v3", credentials=creds, cache_discovery=False) as service:
        meta = (
            service.files()
            .get(fileId=folder_id, fields="id,name,mimeType,trashed,capabilities(canAddChildren)")
            .execute()
        )
    if meta.get("trashed"):
        raise RuntimeError("Target Google Drive folder is in trash")
    if meta.get("mimeType") != "application/vnd.google-apps.folder":
        raise RuntimeError("Target ID is not a Google Drive folder")
    if not (meta.get("capabilities") or {}).get("canAddChildren"):
        raise RuntimeError("Credentials do not have write permission to target folder")
    return meta


_PART_SUFFIX_RE = re.compile(r"\.(\d{4})$")


def _base_archive_path(input_path: Path) -> Path:
    """Strip a split-part suffix like .0001 so all parts are reassembled."""
    match = _PART_SUFFIX_RE.search(input_path.name)
    if match:
        return input_path.with_name(input_path.name[: match.start()])
    return input_path


def _collect_parts(input_path: Path) -> list[Path]:
    """Return single archive or sorted multi-part files (.0001, .0002, ...)."""
    base_path = _base_archive_path(input_path)
    if base_path.is_file():
        return [base_path]
    first = base_path.parent / f"{base_path.name}.0001"
    if not first.is_file():
        raise FileNotFoundError(f"Archive not found: {base_path}")
    parts = []
    idx = 1
    while True:
        part = base_path.parent / f"{base_path.name}.{idx:04d}"
        if not part.is_file():
            break
        parts.append(part)
        idx += 1
    return parts


def _archive_target(dest: Path, name: str) -> Path:
    rel = Path(name)
    if rel.is_absolute() or rel.drive or ".." in rel.parts:
        raise ValueError(f"Unsafe archive member path: {name}")
    target = (dest / rel).resolve()
    if not target.is_relative_to(dest):
        raise ValueError(f"Archive path traversal blocked: {name}")
    return target


def _copy_archive_file(src, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as out_fh:
        while chunk := src.read(131072):
            out_fh.write(chunk)


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> list[Path]:
    extracted: list[Path] = []
    for member in tar.getmembers():
        if not (member.isfile() or member.isdir()):
            continue
        target = _archive_target(dest, member.name)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        src_stream = tar.extractfile(member)
        if src_stream is None:
            continue
        with src_stream:
            _copy_archive_file(src_stream, target)
        extracted.append(target)
    return extracted


def _safe_extract_zip(zf: pyzipper.AESZipFile, dest: Path) -> list[Path]:
    extracted: list[Path] = []
    for info in zf.infolist():
        target = _archive_target(dest, info.filename)
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        with zf.open(info, "r") as src_stream:
            _copy_archive_file(src_stream, target)
        extracted.append(target)
    return extracted


def _check_restore_destination(dest: Path) -> None:
    if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or any(dest.iterdir()))):
        raise ValueError("Restore destination must be absent or an empty directory")


def _verify_databases(extracted: list[Path], stage: Path) -> dict[str, str]:
    checks = {}
    for path in extracted:
        if path.suffix.lower() != ".db":
            continue
        try:
            conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
            try:
                row = conn.execute("PRAGMA integrity_check").fetchone()
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            raise ValueError(f"SQLite integrity check failed for {path.name}") from exc
        if row != ("ok",):
            raise ValueError(f"SQLite integrity check failed for {path.name}")
        checks[str(path.relative_to(stage))] = "ok"
    return checks


def restore_archive(
    input_path: Path,
    key_path: Path | None,
    dest_dir: Path,
    expected_sha256: str | None = None,
    password: str | None = None,
) -> dict:
    """Verify and unpack a backup before publishing it to a new or empty destination."""
    base_path = _base_archive_path(input_path)
    parts = _collect_parts(base_path)
    is_zip = base_path.name.lower().endswith(".zip") or (password is not None and key_path is None)
    if is_zip and not password:
        raise ValueError("Password is required to restore an encrypted .zip backup")
    if not is_zip and key_path is None:
        raise ValueError("Private age key (--key) is required to restore a .tar.gz.age backup")
    dest_dir = dest_dir.absolute()
    _check_restore_destination(dest_dir)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".sally-restore-", dir=dest_dir.parent) as work:
        work = Path(work).resolve()
        stage = work / "restored"
        stage.mkdir(mode=0o700)
        combined = work / ("combined.zip" if is_zip else "combined.tar.gz.age")
        hasher = hashlib.sha256()
        with combined.open("wb") as out_fh:
            for part in parts:
                with part.open("rb") as in_fh:
                    while chunk := in_fh.read(262144):
                        hasher.update(chunk)
                        out_fh.write(chunk)
        actual_sha256 = hasher.hexdigest()
        if expected_sha256 and actual_sha256.lower() != expected_sha256.strip().lower():
            raise ValueError(
                f"SHA-256 mismatch: expected {expected_sha256.strip()}, got {actual_sha256}"
            )

        if is_zip:
            with pyzipper.AESZipFile(combined, mode="r") as zf:
                zf.setpassword(password.encode("utf-8"))
                extracted = _safe_extract_zip(zf, stage)
        else:
            identity = load_age_identity(key_path)
            decrypted = work / "archive.tar.gz"
            with combined.open("rb") as enc_fh, decrypted.open("wb") as dec_fh:
                pyrage.decrypt_io(enc_fh, dec_fh, [identity])
            with tarfile.open(decrypted, mode="r:gz") as tar:
                extracted = _safe_extract(tar, stage)
        db_checks = _verify_databases(extracted, stage)
        _check_restore_destination(dest_dir)
        if dest_dir.exists():
            dest_dir.rmdir()
        stage.rename(dest_dir)

    return {
        "parts": len(parts),
        "sha256": actual_sha256,
        "files": len(extracted),
        "databases": db_checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vps_bot.cli", description="Sally VPN local tools")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("age-keygen", help="Generate local X25519 age keypair")
    p_kg.add_argument("--out", type=Path, required=True, help="Output private key file")
    p_kg.add_argument("--force", action="store_true", help="Overwrite existing key file")

    p_av = sub.add_parser("age-verify", help="Verify an age public recipient string")
    p_av.add_argument("recipient", help="Public age1... recipient string")

    p_ga = sub.add_parser("google-auth", help="Authorize Google Drive via browser OAuth2 PKCE")
    p_ga.add_argument("--client-secrets", type=Path, required=True, help="OAuth client JSON file")
    p_ga.add_argument("--out", type=Path, required=True, help="Output authorized_user JSON file")
    p_ga.add_argument("--no-browser", action="store_true", help="Print URL without opening browser")

    p_dc = sub.add_parser("drive-check", help="Check Google Drive folder access")
    p_dc.add_argument("--oauth", type=Path, required=True, help="authorized_user JSON file")
    p_dc.add_argument("--folder", required=True, help="Google Drive folder ID")

    p_rs = sub.add_parser("restore", help="Verify, decrypt, extract, and check SQLite backups")
    p_rs.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to .tar.gz.age or .zip (or base path for .0001 parts)",
    )
    p_rs.add_argument("--key", type=Path, default=None, help="Owner private age key file (for .age)")
    p_rs.add_argument("--dest", type=Path, required=True, help="New or empty destination directory")
    p_rs.add_argument("--sha256", default=None, help="Expected SHA-256 of encrypted archive")

    args = parser.parse_args(argv)
    if args.cmd == "age-keygen":
        pub = age_keygen(args.out, force=args.force)
        print(f"Private key saved locally to: {args.out}")
        print(f"Public recipient (for backup.toml): {pub}")
        return 0
    if args.cmd == "age-verify":
        pub = age_verify(args.recipient)
        print(f"Valid age recipient: {pub}")
        return 0
    if args.cmd == "google-auth":
        out = google_auth(args.client_secrets, args.out, open_browser=not args.no_browser)
        print(f"Saved OAuth credentials with refresh_token to: {out}")
        return 0
    if args.cmd == "drive-check":
        meta = drive_check(args.oauth, args.folder)
        print(f"OK: folder '{meta['name']}' ({meta['id']}) is writable.")
        return 0
    if args.cmd == "restore":
        password = None
        if _base_archive_path(args.input).suffix.lower() == ".zip":
            if args.key is not None:
                p_rs.error("--key is only used for age archives")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("ZIP password: ")
            except (getpass.GetPassWarning, EOFError):
                p_rs.error("ZIP restore requires a terminal for hidden password entry")
        report = restore_archive(
            args.input,
            args.key,
            args.dest,
            expected_sha256=args.sha256,
            password=password,
        )
        print(
            f"Restored {report['files']} files from {report['parts']} part(s).\n"
            f"SHA-256: {report['sha256']}\n"
            f"SQLite checks: {report['databases']}"
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
