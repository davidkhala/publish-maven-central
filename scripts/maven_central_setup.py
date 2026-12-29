#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "PGPym>=0.6.2",
#   "cryptography>=43.0.0",
# ]
# ///
"""Automate Maven Central Publish Runbook (Steps 1-4) with pure Python.

Supports:
- Parsing Maven <server> user-token XML
- Pure-Python RSA-4096 OpenPGP key generation (or reusing an existing key)
- Pure-Python HKP public key upload & verification against keyserver.ubuntu.com
- Encrypted multi-client vault (~/.config/maven-central-setup/vault.enc)
- Applying secrets to GitHub repositories/orgs via `gh secret set`
- Optional ~/.gradle/gradle.properties merge and Step 4/5 snippet generation
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import difflib
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import xml.etree.ElementTree as ET

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
    import pgpy
    from pgpy.constants import (
        CompressionAlgorithm,
        HashAlgorithm,
        KeyFlags,
        PubKeyAlgorithm,
        SymmetricKeyAlgorithm,
    )

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning, module=r"^pgpy(\.|$)")
warnings.filterwarnings("ignore", message=r".*Self-sigs verification.*", module=r"^pgpy(\.|$)")
warnings.filterwarnings("ignore", message=r".*Revocation checks.*", module=r"^pgpy(\.|$)")
warnings.filterwarnings("ignore", message=r".*Flags \(s\.a\. `disabled`\).*", module=r"^pgpy(\.|$)")

DEFAULT_KEYSERVER = "https://keyserver.ubuntu.com"
DEFAULT_VAULT_PATH = Path.home() / ".config" / "maven-central-setup" / "vault.enc"
DEFAULT_GRADLE_PROPERTIES_PATH = Path.home() / ".gradle" / "gradle.properties"
VAULT_FORMAT = "maven-central-vault-v1"
PBKDF2_ITERATIONS = 600_000
IGNORED_SCAN_DIRS = {
    ".git",
    ".gradle",
    "build",
    "out",
    "bin",
    "node_modules",
    ".idea",
    "__pycache__",
    ".venv",
    "venv",
}


def parse_server_xml(xml_text: str) -> tuple[str, str]:
    """Parse Maven <server> XML and return (username, password)."""
    cleaned = xml_text.strip()
    if not cleaned:
        raise ValueError("Server XML input is empty.")
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid server XML: {exc}") from exc

    server_el = root if root.tag == "server" else root.find(".//server")
    if server_el is None:
        raise ValueError("XML does not contain a <server> element.")

    user_el = server_el.find("username")
    pass_el = server_el.find("password")
    username = (user_el.text or "").strip() if user_el is not None else ""
    password = (pass_el.text or "").strip() if pass_el is not None else ""

    if not username:
        raise ValueError("Missing or empty <username> in <server> XML.")
    if not password:
        raise ValueError("Missing or empty <password> in <server> XML.")
    return username, password


def read_server_xml_interactive() -> str:
    """Prompt the user to paste <server>...</server> XML, stopping at </server> or EOF."""
    print("Paste your Central Portal User Token XML (ends automatically on </server>):")
    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        lines.append(line)
        if "</server>" in line:
            break
    return "\n".join(lines)


def _extract_primary_uid(key: pgpy.PGPKey) -> tuple[str | None, str | None]:
    """Extract (name, email) from the first User ID on a PGPKey."""
    for uid in key.userids:
        return (uid.name or None, uid.email or None)
    return (None, None)


def generate_gpg_key(
    name: str,
    email: str,
    passphrase: str | None = None,
    key_size: int = 4096,
) -> dict[str, str]:
    """Generate an OpenPGP RSA key pair in pure Python and return key metadata."""
    if not name.strip():
        raise ValueError("GPG user name must not be empty.")
    if not email.strip():
        raise ValueError("GPG user email must not be empty.")

    effective_passphrase = secrets.token_urlsafe(32) if passphrase is None else passphrase

    key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, key_size)
    uid = pgpy.PGPUID.new(name.strip(), email=email.strip())
    key.add_uid(
        uid,
        usage={KeyFlags.Sign, KeyFlags.Certify},
        hashes=[HashAlgorithm.SHA256, HashAlgorithm.SHA384, HashAlgorithm.SHA512],
        ciphers=[
            SymmetricKeyAlgorithm.AES256,
            SymmetricKeyAlgorithm.AES192,
            SymmetricKeyAlgorithm.AES128,
        ],
        compression=[
            CompressionAlgorithm.ZLIB,
            CompressionAlgorithm.ZIP,
            CompressionAlgorithm.Uncompressed,
        ],
    )
    if effective_passphrase:
        key.protect(effective_passphrase, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)

    fingerprint = str(key.fingerprint).replace(" ", "").upper()
    return {
        "key_id": fingerprint[-8:],
        "fingerprint": fingerprint,
        "name": name.strip(),
        "email": email.strip(),
        "passphrase": effective_passphrase,
        "private_key": str(key),
        "public_key": str(key.pubkey),
    }


def load_existing_gpg_key(private_key_text: str, passphrase: str) -> dict[str, str]:
    """Load an existing ASCII-armored PGP private key, verify passphrase, and extract metadata."""
    if not private_key_text.strip():
        raise ValueError("Private key content is empty.")
    key, _ = pgpy.PGPKey.from_blob(private_key_text)
    if key.is_public:
        raise ValueError("Provided key is a public key; an ASCII-armored private key is required.")
    if key.is_protected:
        if not passphrase:
            raise ValueError("Private key is passphrase-protected; please provide --gpg-passphrase.")
        try:
            with key.unlock(passphrase):
                pass
        except Exception as exc:
            raise ValueError(f"Failed to unlock private key with provided passphrase: {exc}") from exc

    fingerprint = str(key.fingerprint).replace(" ", "").upper()
    uid_name, uid_email = _extract_primary_uid(key)
    return {
        "key_id": fingerprint[-8:],
        "fingerprint": fingerprint,
        "name": uid_name or "",
        "email": uid_email or "",
        "passphrase": passphrase,
        "private_key": str(key),
        "public_key": str(key.pubkey),
    }


def upload_public_key_hkp(
    public_key_armored: str,
    keyserver: str = DEFAULT_KEYSERVER,
    timeout: int = 30,
) -> None:
    """Upload an ASCII-armored PGP public key via HKP POST /pks/add."""
    base_url = keyserver.rstrip("/")
    url = f"{base_url}/pks/add"
    body = urllib.parse.urlencode({"keytext": public_key_armored}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status < 200 or resp.status >= 300:
                raise RuntimeError(f"Keyserver upload failed with HTTP {resp.status}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Keyserver upload failed (HTTP {exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to reach keyserver {base_url}: {exc.reason}") from exc


def check_public_key_hkp(
    fingerprint_or_key_id: str,
    keyserver: str = DEFAULT_KEYSERVER,
    timeout: int = 15,
) -> bool:
    """Check whether a PGP public key is retrievable from an HKP keyserver."""
    clean_id = fingerprint_or_key_id.strip().lstrip("0x").lstrip("0X")
    base_url = keyserver.rstrip("/")
    query = urllib.parse.urlencode({"op": "get", "options": "mr", "search": f"0x{clean_id}"})
    url = f"{base_url}/pks/lookup?{query}"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            return resp.status == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in text
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise RuntimeError(f"Keyserver lookup failed (HTTP {exc.code})") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to reach keyserver {base_url}: {exc.reason}") from exc


def wait_for_keyserver_propagation(
    fingerprint_or_key_id: str,
    keyserver: str = DEFAULT_KEYSERVER,
    max_attempts: int = 5,
    base_delay: float = 2.0,
) -> bool:
    """Poll HKP keyserver with linear backoff until the uploaded key is visible."""
    for attempt in range(1, max_attempts + 1):
        if check_public_key_hkp(fingerprint_or_key_id, keyserver=keyserver):
            return True
        if attempt < max_attempts:
            time.sleep(base_delay * attempt)
    return False


def _derive_vault_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_vault(payload: dict, password: str) -> dict:
    """Encrypt a vault payload dictionary into a JSON-serializable envelope."""
    if not password:
        raise ValueError("Vault password must not be empty.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_vault_key(password, salt, PBKDF2_ITERATIONS)
    plaintext = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {
        "format": VAULT_FORMAT,
        "kdf": "pbkdf2-sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_vault(envelope: dict, password: str) -> dict:
    """Decrypt a vault envelope dictionary using the provided master password."""
    if envelope.get("format") != VAULT_FORMAT:
        raise ValueError("Unsupported or corrupted vault format.")
    try:
        iterations = int(envelope["iterations"])
        salt = base64.b64decode(envelope["salt"])
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        key = _derive_vault_key(password, salt, iterations)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        data = json.loads(plaintext.decode("utf-8"))
    except (InvalidTag, KeyError, ValueError, TypeError) as exc:
        raise ValueError("Invalid vault password or corrupted vault file.") from exc
    if not isinstance(data, dict):
        raise ValueError("Corrupted vault payload.")
    return data


def save_vault(path: Path, payload: dict, password: str) -> None:
    """Encrypt and save the vault to disk with restrictive permissions."""
    envelope = encrypt_vault(payload, password)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)


def load_vault(path: Path, password: str) -> dict:
    """Load and decrypt a vault file from disk."""
    if not path.is_file():
        raise FileNotFoundError(f"Vault file not found: {path}")
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("Corrupted vault file (invalid JSON).") from exc
    return decrypt_vault(envelope, password)


def resolve_vault_password(flag_password: str | None, *, confirm: bool = False) -> str:
    """Resolve vault master password from CLI flag, env var, or interactive prompt."""
    if flag_password:
        return flag_password
    env_pw = os.environ.get("MAVEN_CENTRAL_VAULT_PASSWORD")
    if env_pw:
        return env_pw
    prompt = "Create vault master password: " if confirm else "Enter vault master password: "
    pw = getpass.getpass(prompt)
    if not pw:
        raise ValueError("Vault password must not be empty.")
    if confirm:
        pw2 = getpass.getpass("Confirm vault master password: ")
        if pw != pw2:
            raise ValueError("Vault passwords do not match.")
    return pw


def parse_git_remote(url: str) -> tuple[str, str, str]:
    """Parse SSH or HTTPS git remote URL into (host, owner, repo)."""
    cleaned = url.strip()
    ssh_match = re.match(r"^(?:[^@]+@)?([^:/]+):([^/]+)/([^/]+?)(?:\.git)?/?$", cleaned)
    if ssh_match and not cleaned.startswith(("http://", "https://", "ssh://")):
        return ssh_match.group(1), ssh_match.group(2), ssh_match.group(3)

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme in {"http", "https", "ssh"} and parsed.hostname:
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            repo_name = parts[-1][:-4] if parts[-1].endswith(".git") else parts[-1]
            return parsed.hostname, parts[-2], repo_name

    raise ValueError(f"Unable to parse git remote URL: {url}")


def _run_git(args: list[str], cwd: Path | None = None) -> str | None:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=True,
        )
        out = proc.stdout.strip()
        return out or None
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def detect_git_context(cwd: Path | None = None) -> dict[str, str | None]:
    """Detect git user name, email, and origin remote info from current repo."""
    remote_url = _run_git(["remote", "get-url", "origin"], cwd=cwd)
    host = owner = repo = None
    if remote_url:
        try:
            host, owner, repo = parse_git_remote(remote_url)
        except ValueError:
            pass
    return {
        "user_name": _run_git(["config", "user.name"], cwd=cwd),
        "user_email": _run_git(["config", "user.email"], cwd=cwd),
        "remote_url": remote_url,
        "host": host,
        "owner": owner,
        "repo": repo,
    }


def build_runbook_secrets_map(vault: dict) -> dict[str, str]:
    """Build the 5 Runbook GitHub Actions secret key-value pairs from a decrypted vault."""
    cp = vault["central_portal"]
    gpg = vault["gpg"]
    return {
        "MAVEN_CENTRAL_USERNAME": cp["username"],
        "MAVEN_CENTRAL_PASSWORD": cp["password"],
        "SIGNING_IN_MEMORY_KEY": gpg["private_key"],
        "SIGNING_IN_MEMORY_KEY_ID": gpg["key_id"],
        "SIGNING_IN_MEMORY_KEY_PASSWORD": gpg["passphrase"],
    }


def set_github_secrets_via_gh(
    secrets_map: dict[str, str],
    *,
    repo: str | None = None,
    org: str | None = None,
    host: str = "github.com",
    env_name: str | None = None,
    visibility: str = "private",
    dry_run: bool = False,
) -> list[list[str]]:
    """Set GitHub Actions secrets using `gh secret set` with stdin values."""
    if bool(repo) == bool(org):
        raise ValueError("Specify exactly one of repo or org.")
    if not dry_run and shutil.which("gh") is None:
        raise RuntimeError("`gh` CLI not found in PATH. Install GitHub CLI and run `gh auth login`.")

    commands: list[list[str]] = []
    child_env = os.environ.copy()
    child_env["GH_HOST"] = host

    target_repo = repo
    if target_repo and not target_repo.startswith(("http://", "https://")) and not target_repo.startswith(f"{host}/"):
        target_repo = f"https://{host}/{target_repo}"

    for secret_name, secret_value in secrets_map.items():
        cmd = ["gh", "secret", "set", secret_name]
        if target_repo:
            cmd.extend(["--repo", target_repo])
        elif org:
            cmd.extend(["--org", org, "--visibility", visibility])
        if env_name:
            cmd.extend(["--env", env_name])
        commands.append(cmd)

        if not dry_run:
            proc = subprocess.run(
                cmd,
                input=secret_value,
                text=True,
                capture_output=True,
                env=child_env,
            )
            if proc.returncode != 0:
                stderr = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(f"`gh secret set {secret_name}` failed: {stderr}")

    return commands


def _escape_java_property_value(value: str) -> str:
    """Escape backslashes and newlines for Java .properties format."""
    escaped = value.replace("\\", "\\\\").replace("\r\n", "\n").replace("\r", "\n")
    return escaped.replace("\n", "\\n")


def merge_gradle_properties(path: Path, props: dict[str, str]) -> None:
    """Update or append Gradle properties in-place while preserving comments and other keys."""
    existing_lines: list[str] = []
    if path.is_file():
        existing_lines = path.read_text(encoding="utf-8").splitlines()

    remaining = dict(props)
    updated_lines: list[str] = []
    key_pattern = re.compile(r"^\s*([^#!\s=]+)\s*=")

    for line in existing_lines:
        match = key_pattern.match(line)
        if match and match.group(1) in remaining:
            key = match.group(1)
            updated_lines.append(f"{key}={_escape_java_property_value(remaining.pop(key))}")
        else:
            updated_lines.append(line)

    for key, value in remaining.items():
        updated_lines.append(f"{key}={_escape_java_property_value(value)}")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)


def render_maven_publishing_block(
    *,
    repo_url: str,
    author_id: str,
    author_name: str,
    inception_year: str,
) -> str:
    """Render the mavenPublishing { ... } Groovy DSL block."""
    clean_url = repo_url.rstrip("/")
    owner_url = clean_url.rsplit("/", 1)[0] if "/" in clean_url else clean_url
    git_https = f"{clean_url}.git"
    parsed = urllib.parse.urlparse(clean_url)
    host = parsed.hostname or "github.com"
    path_part = parsed.path.lstrip("/")
    git_ssh = f"scm:git:ssh://git@{host}/{path_part}.git"

    return f"""mavenPublishing {{
    publishToMavenCentral(true)

    if (findProperty('signingInMemoryKey')
            || findProperty('signing.keyId')
            || gradle.startParameter.taskNames.any {{ it.contains('MavenCentral') }}) {{
        signAllPublications()
    }}

    pom {{
        name = project.name
        description = project.provider {{ project.description ?: 'Library description' }}
        inceptionYear = '{inception_year}'
        url = '{clean_url}'

        licenses {{
            license {{
                name = 'The Apache License, Version 2.0'
                url = 'https://www.apache.org/licenses/LICENSE-2.0.txt'
                distribution = 'repo'
            }}
        }}

        developers {{
            developer {{
                id = '{author_id}'
                name = '{author_name}'
                url = '{owner_url}'
            }}
        }}

        scm {{
            url = '{clean_url}'
            connection = 'scm:git:{git_https}'
            developerConnection = '{git_ssh}'
        }}
    }}
}}"""


def render_build_gradle_snippet(
    *,
    group: str,
    repo_url: str,
    author_id: str,
    author_name: str,
    inception_year: str,
) -> str:
    """Render a standalone Step 4 Groovy build.gradle snippet."""
    publishing_block = render_maven_publishing_block(
        repo_url=repo_url,
        author_id=author_id,
        author_name=author_name,
        inception_year=inception_year,
    )
    return f"""plugins {{
    id 'java-library'
    id 'com.vanniktech.maven.publish' version '0.37.0'
}}

group = '{group}'
version = findProperty('releaseVersion') ?: '0.1.0'

{publishing_block}"""


def discover_gradle_files(root: Path) -> list[Path]:
    """Recursively find build.gradle files under root, pruning build/VCS directories."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_SCAN_DIRS)
        if "build.gradle" in filenames:
            found.append(Path(dirpath) / "build.gradle")
    return sorted(found)


def _find_block_close_index(text: str, open_brace_idx: int) -> int | None:
    """Find matching '}' index for '{' at open_brace_idx, skipping quotes and // comments."""
    depth = 0
    i = open_brace_idx
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {"'", '"'}:
            in_quote = ch
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _insert_after_plugins_or_top(text: str, line_to_insert: str) -> str:
    """Insert a line right after plugins { ... } if present, otherwise at file start."""
    m = re.search(r"^[ \t]*plugins\s*\{", text, re.M)
    if m:
        close_idx = _find_block_close_index(text, text.index("{", m.start()))
        if close_idx is not None:
            line_end = text.find("\n", close_idx)
            insert_pos = len(text) if line_end == -1 else line_end + 1
            return text[:insert_pos] + line_to_insert + "\n" + text[insert_pos:]
    return line_to_insert + "\n" + text


def patch_build_gradle(
    content: str,
    *,
    group: str | None,
    default_group: str,
    repo_url: str,
    author_id: str,
    author_name: str,
    inception_year: str,
) -> tuple[str, list[str]]:
    """Idempotently inline-patch a Groovy build.gradle for Maven Central publishing."""
    updated = content
    changes: list[str] = []

    if "com.vanniktech.maven.publish" not in updated:
        m = re.search(r"^[ \t]*plugins\s*\{", updated, re.M)
        if m:
            close_idx = _find_block_close_index(updated, updated.index("{", m.start()))
            if close_idx is None:
                raise ValueError("Malformed plugins { ... } block in build.gradle.")
            line_start = updated.rfind("\n", 0, close_idx) + 1
            plugin_line = "    id 'com.vanniktech.maven.publish' version '0.37.0'\n"
            updated = updated[:line_start] + plugin_line + updated[line_start:]
        else:
            updated = (
                "plugins {\n"
                "    id 'java-library'\n"
                "    id 'com.vanniktech.maven.publish' version '0.37.0'\n"
                "}\n\n"
                + updated
            )
        changes.append("added com.vanniktech.maven.publish plugin")

    group_match = re.search(r"^[ \t]*group\s*=.*$", updated, re.M)
    if group is not None:
        new_group_line = f"group = '{group}'"
        if group_match:
            if group_match.group(0).strip() != new_group_line:
                updated = updated[: group_match.start()] + new_group_line + updated[group_match.end() :]
                changes.append(f"updated group to '{group}'")
        else:
            updated = _insert_after_plugins_or_top(updated, new_group_line)
            changes.append(f"added group = '{group}'")
    elif not group_match:
        updated = _insert_after_plugins_or_top(updated, f"group = '{default_group}'")
        changes.append(f"added default group = '{default_group}'")

    if "findProperty('releaseVersion')" not in updated and 'findProperty("releaseVersion")' not in updated:
        ver_match = re.search(r"^[ \t]*version\s*=\s*(['\"])([^'\"]*)\1[ \t]*$", updated, re.M)
        if ver_match:
            ver_val = ver_match.group(2) or "0.1.0"
            new_ver_line = f"version = findProperty('releaseVersion') ?: '{ver_val}'"
            updated = updated[: ver_match.start()] + new_ver_line + updated[ver_match.end() :]
            changes.append("enabled -PreleaseVersion override on version")
        else:
            new_ver_line = "version = findProperty('releaseVersion') ?: '0.1.0'"
            gm = re.search(r"^[ \t]*group\s*=.*$", updated, re.M)
            if gm:
                line_end = updated.find("\n", gm.end())
                insert_pos = len(updated) if line_end == -1 else line_end + 1
                updated = updated[:insert_pos] + new_ver_line + "\n" + updated[insert_pos:]
            else:
                updated = _insert_after_plugins_or_top(updated, new_ver_line)
            changes.append("added version with -PreleaseVersion fallback")

    if re.search(r"^\s*mavenPublishing\s*\{", updated, re.M) is None:
        block = render_maven_publishing_block(
            repo_url=repo_url,
            author_id=author_id,
            author_name=author_name,
            inception_year=inception_year,
        )
        updated = updated.rstrip() + "\n\n" + block + "\n"
        changes.append("appended mavenPublishing block")

    return updated, changes


def format_unified_diff(old_text: str, new_text: str, label: str) -> str:
    """Return a unified diff string between old_text and new_text."""
    diff_lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{label}",
        tofile=f"b/{label}",
    )
    return "".join(diff_lines)


def _confirm_yes_no(prompt: str, *, auto_yes: bool) -> bool:
    if auto_yes:
        return True
    ans = input(prompt).strip().lower()
    return ans in {"y", "yes"}


def _select_gradle_files(discovered: list[Path], *, cwd: Path, auto_yes: bool) -> list[Path]:
    """Interactively confirm which discovered build.gradle file(s) to edit."""
    if not discovered:
        return []
    print("Discovered build.gradle file(s):")
    for idx, path in enumerate(discovered, start=1):
        try:
            rel = path.relative_to(cwd)
        except ValueError:
            rel = path
        print(f"  [{idx}] {rel}")

    if auto_yes:
        return discovered

    if len(discovered) == 1:
        ans = input("Edit this file? [Y/n]: ").strip().lower()
        return discovered if ans in {"", "y", "yes", "1"} else []

    raw = input("Select file number(s) to edit (e.g. 1,2 or 'all', Enter to skip): ").strip().lower()
    if not raw or raw in {"n", "no"}:
        return []
    if raw == "all":
        return discovered

    selected: list[Path] = []
    for part in raw.split(","):
        part = part.strip()
        if not part.isdigit():
            raise ValueError(f"Invalid selection: {part}")
        idx = int(part)
        if idx < 1 or idx > len(discovered):
            raise ValueError(f"Selection out of range: {idx}")
        if discovered[idx - 1] not in selected:
            selected.append(discovered[idx - 1])
    return selected


def render_caller_workflow_yaml(working_directory: str = ".") -> str:
    """Render a caller workflow using davidkhala/setup-gradle and davidkhala/publish-maven-central."""
    wd_line = (
        f"          working-directory: '{working_directory}'\n"
        if working_directory and working_directory != "."
        else ""
    )
    return f"""name: Publish to Maven Central

on:
  release:
    types: [published]
  workflow_dispatch:
    inputs:
      version:
        description: 'Release version (leave empty to use tag or build.gradle default)'
        required: false
        default: ''

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: davidkhala/setup-gradle@main
        with:
{wd_line}          tasks: ''

      - uses: davidkhala/publish-maven-central@main
        with:
{wd_line}          maven-central-username: ${{{{ secrets.MAVEN_CENTRAL_USERNAME }}}}
          maven-central-password: ${{{{ secrets.MAVEN_CENTRAL_PASSWORD }}}}
          signing-key: ${{{{ secrets.SIGNING_IN_MEMORY_KEY }}}}
          signing-key-id: ${{{{ secrets.SIGNING_IN_MEMORY_KEY_ID }}}}
          signing-key-password: ${{{{ secrets.SIGNING_IN_MEMORY_KEY_PASSWORD }}}}
          version: ${{{{ inputs.version }}}}
"""


def _cmd_init(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault).expanduser()
    if vault_path.exists() and not args.force:
        raise FileExistsError(
            f"Vault already exists at {vault_path}. Pass --force to overwrite."
        )

    if args.username or args.password:
        if not (args.username and args.password):
            raise ValueError("Both --username and --password must be provided together.")
        username, password = args.username.strip(), args.password.strip()
    elif args.token_xml:
        if args.token_xml == "-":
            xml_text = sys.stdin.read()
        else:
            xml_text = Path(args.token_xml).expanduser().read_text(encoding="utf-8")
        username, password = parse_server_xml(xml_text)
    else:
        xml_text = read_server_xml_interactive()
        username, password = parse_server_xml(xml_text)

    git_ctx = detect_git_context()

    if args.gpg_key:
        raw_key = Path(args.gpg_key).expanduser().read_text(encoding="utf-8")
        gpg_passphrase = (
            args.gpg_passphrase
            if args.gpg_passphrase is not None
            else getpass.getpass("Enter passphrase for existing GPG key (leave empty if unprotected): ")
        )
        gpg_data = load_existing_gpg_key(raw_key, gpg_passphrase)
        print(f"Loaded existing GPG key: {gpg_data['key_id']} ({gpg_data['fingerprint']})")
    else:
        name = args.name or git_ctx["user_name"] or input("GPG key owner name: ").strip()
        email = args.email or git_ctx["user_email"] or input("GPG key owner email: ").strip()
        print(f"Generating {args.key_size}-bit RSA OpenPGP key in pure Python (this may take a few seconds)...")
        gpg_data = generate_gpg_key(
            name=name,
            email=email,
            passphrase=args.gpg_passphrase,
            key_size=args.key_size,
        )
        print(f"Generated GPG key: {gpg_data['key_id']} ({gpg_data['fingerprint']})")

    if not args.skip_upload:
        print(f"Uploading public key to {args.keyserver}...")
        upload_public_key_hkp(gpg_data["public_key"], keyserver=args.keyserver)
        visible = wait_for_keyserver_propagation(gpg_data["fingerprint"], keyserver=args.keyserver)
        if visible:
            print(f"Verified public key is live on {args.keyserver}.")
        else:
            print(
                f"Warning: key uploaded to {args.keyserver}, but lookup did not confirm propagation yet.",
                file=sys.stderr,
            )

    vault_payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "central_portal": {
            "username": username,
            "password": password,
        },
        "gpg": {
            **gpg_data,
            "keyserver": args.keyserver,
        },
    }
    vault_pw = resolve_vault_password(args.vault_password, confirm=True)
    save_vault(vault_path, vault_payload, vault_pw)
    print(f"Encrypted vault saved to {vault_path}")
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault).expanduser()
    vault_pw = resolve_vault_password(args.vault_password, confirm=False)
    vault = load_vault(vault_path, vault_pw)
    git_ctx = detect_git_context()

    if not args.skip_secrets:
        repo = args.repo
        org = args.org
        host = args.host
        if not repo and not org:
            if git_ctx["owner"] and git_ctx["repo"]:
                repo = f"{git_ctx['owner']}/{git_ctx['repo']}"
                if not args.host_explicit and git_ctx["host"]:
                    host = git_ctx["host"]
            else:
                raise ValueError("Could not detect git repo; pass --repo <owner/repo>, --org <org>, or --skip-secrets.")

        secrets_map = build_runbook_secrets_map(vault)
        commands = set_github_secrets_via_gh(
            secrets_map,
            repo=repo,
            org=org,
            host=host,
            env_name=args.env,
            visibility=args.visibility,
            dry_run=args.dry_run,
        )
        if args.dry_run:
            print("Dry-run `gh secret set` commands:")
            for cmd in commands:
                print("  " + " ".join(cmd))
        else:
            target = f"org={org}" if org else f"repo={repo}"
            print(f"Successfully set {len(commands)} GitHub Actions secrets on {host} ({target}).")

    if args.local_credentials_cache:
        gp_path = Path(args.gradle_properties_path).expanduser()
        if args.dry_run:
            print(f"Dry-run: would cache 5 credentials into {gp_path}")
        else:
            cp = vault["central_portal"]
            gpg = vault["gpg"]
            merge_gradle_properties(
                gp_path,
                {
                    "mavenCentralUsername": cp["username"],
                    "mavenCentralPassword": cp["password"],
                    "signingInMemoryKey": gpg["private_key"],
                    "signingInMemoryKeyId": gpg["key_id"],
                    "signingInMemoryKeyPassword": gpg["passphrase"],
                },
            )
            print(f"Cached local credentials in {gp_path}")

    if args.setup_gradle:
        cwd = Path.cwd()
        owner = git_ctx["owner"] or "<owner>"
        repo_name = git_ctx["repo"] or "<repo>"
        host = git_ctx["host"] or "github.com"
        default_url = f"https://{host}/{owner}/{repo_name}"
        default_group = f"io.github.{owner}" if owner != "<owner>" else "io.github.<owner>"

        if args.gradle_file:
            target_files = [Path(p).expanduser() for p in args.gradle_file]
            for tf in target_files:
                if not tf.is_file():
                    raise FileNotFoundError(f"build.gradle file not found: {tf}")
        else:
            discovered = discover_gradle_files(cwd)
            if not discovered:
                raise FileNotFoundError(f"No build.gradle files found under {cwd}.")
            target_files = _select_gradle_files(discovered, cwd=cwd, auto_yes=args.yes)

        for tf in target_files:
            original = tf.read_text(encoding="utf-8")
            patched, changes = patch_build_gradle(
                original,
                group=args.group,
                default_group=default_group,
                repo_url=args.repo_url or default_url,
                author_id=args.author_id or owner,
                author_name=args.author_name or vault["gpg"].get("name") or owner,
                inception_year=args.inception_year,
            )
            if not changes:
                print(f"{tf}: already configured for Maven Central publishing.")
                continue
            print(f"\nProposed diff for {tf} ({', '.join(changes)}):")
            print(format_unified_diff(original, patched, str(tf)))
            if args.dry_run:
                print(f"Dry-run: skipped writing {tf}")
                continue
            if _confirm_yes_no(f"Apply changes to {tf}? [y/N]: ", auto_yes=args.yes):
                tf.write_text(patched, encoding="utf-8")
                print(f"Updated {tf}")
            else:
                print(f"Skipped {tf}")

    if args.setup_workflow:
        wf_path = Path(args.workflow_path).expanduser()
        wf_content = render_caller_workflow_yaml(working_directory=args.working_directory)
        existing_wf = wf_path.read_text(encoding="utf-8") if wf_path.is_file() else ""
        if existing_wf == wf_content:
            print(f"{wf_path}: already up to date.")
        else:
            print(f"\nProposed workflow at {wf_path}:")
            if existing_wf:
                print(format_unified_diff(existing_wf, wf_content, str(wf_path)))
            else:
                print(wf_content)
            if args.dry_run:
                print(f"Dry-run: skipped writing {wf_path}")
            elif _confirm_yes_no(f"Write workflow to {wf_path}? [y/N]: ", auto_yes=args.yes):
                wf_path.parent.mkdir(parents=True, exist_ok=True)
                wf_path.write_text(wf_content, encoding="utf-8")
                print(f"Wrote {wf_path}")
            else:
                print(f"Skipped {wf_path}")

    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault).expanduser()
    vault_pw = resolve_vault_password(args.vault_password, confirm=False)
    vault = load_vault(vault_path, vault_pw)
    gpg = vault["gpg"]
    keyserver = gpg.get("keyserver") or DEFAULT_KEYSERVER

    print(f"Vault path:              {vault_path}")
    print(f"Created at:              {vault.get('created_at', 'unknown')}")
    print(f"Central Portal username: {vault['central_portal']['username']}")
    print(f"GPG Key ID (8-char):     {gpg['key_id']}")
    print(f"GPG Fingerprint:         {gpg['fingerprint']}")
    print(f"GPG UID:                 {gpg.get('name', '')} <{gpg.get('email', '')}>")
    print(f"Keyserver:               {keyserver}")

    if args.check_keyserver:
        found = check_public_key_hkp(gpg["fingerprint"], keyserver=keyserver)
        print(f"Keyserver live check:    {'FOUND' if found else 'NOT FOUND'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Automate Maven Central Publish Runbook (Steps 1-4) in pure Python."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Parse token XML, generate/load GPG key, upload to keyserver, and save encrypted vault.")
    p_init.add_argument("--vault", default=str(DEFAULT_VAULT_PATH), help="Path to encrypted vault file.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing vault file.")
    p_init.add_argument("--vault-password", help="Vault master password (or set MAVEN_CENTRAL_VAULT_PASSWORD).")
    p_init.add_argument("--token-xml", help="Path to Central Portal User Token XML file, or '-' to read from stdin.")
    p_init.add_argument("--username", help="Central Portal User Token username (bypasses XML prompt).")
    p_init.add_argument("--password", help="Central Portal User Token password (bypasses XML prompt).")
    p_init.add_argument("--name", help="GPG key owner name (defaults to git user.name).")
    p_init.add_argument("--email", help="GPG key owner email (defaults to git user.email).")
    p_init.add_argument("--key-size", type=int, default=4096, help="RSA key size in bits (default: 4096).")
    p_init.add_argument("--gpg-key", help="Path to existing ASCII-armored private key to reuse.")
    p_init.add_argument("--gpg-passphrase", help="GPG key passphrase (auto-generated if omitted for new key).")
    p_init.add_argument("--keyserver", default=DEFAULT_KEYSERVER, help=f"HKP keyserver URL (default: {DEFAULT_KEYSERVER}).")
    p_init.add_argument("--skip-upload", action="store_true", help="Skip uploading public key to keyserver.")
    p_init.set_defaults(func=_cmd_init)

    # apply
    p_apply = sub.add_parser("apply", help="Apply saved vault secrets to GitHub via `gh secret set` and optionally scaffold local/repo files.")
    p_apply.add_argument("--vault", default=str(DEFAULT_VAULT_PATH), help="Path to encrypted vault file.")
    p_apply.add_argument("--vault-password", help="Vault master password (or set MAVEN_CENTRAL_VAULT_PASSWORD).")
    p_apply.add_argument("--repo", help="Target GitHub repository (owner/repo). Defaults to git origin.")
    p_apply.add_argument("--org", help="Target GitHub organization (sets org-level secrets instead of repo-level).")
    p_apply.add_argument("--host", default=None, help="GitHub host (default: detected from origin or github.com).")
    p_apply.add_argument("--env", help="Optional GitHub Actions environment name.")
    p_apply.add_argument("--visibility", default="private", choices=["private", "all", "selected"], help="Org secret visibility (default: private).")
    p_apply.add_argument("--skip-secrets", action="store_true", help="Skip running `gh secret set`.")
    p_apply.add_argument("--dry-run", action="store_true", help="Print `gh secret set` commands without executing.")
    p_apply.add_argument("--local-credentials-cache", action="store_true", help="Cache the 5 credentials into ~/.gradle/gradle.properties for local publishing.")
    p_apply.add_argument("--gradle-properties-path", default=str(DEFAULT_GRADLE_PROPERTIES_PATH), help="Custom gradle.properties path for --local-credentials-cache.")
    p_apply.add_argument("--setup-gradle", action="store_true", help="Discover build.gradle, confirm target(s), and inline-edit Maven Central publishing config.")
    p_apply.add_argument("--gradle-file", action="append", help="Explicit build.gradle path(s) to edit with --setup-gradle (skips auto-scan).")
    p_apply.add_argument("--group", help="Maven groupId override for --setup-gradle.")
    p_apply.add_argument("--repo-url", help="Repository URL for --setup-gradle.")
    p_apply.add_argument("--author-id", help="Developer id for --setup-gradle.")
    p_apply.add_argument("--author-name", help="Developer name for --setup-gradle.")
    p_apply.add_argument("--inception-year", default=str(datetime.now().year), help="POM inceptionYear (default: current year).")
    p_apply.add_argument("--setup-workflow", action="store_true", help="Generate caller workflow YAML invoking the reusable Maven Central publish workflow.")
    p_apply.add_argument("--workflow-path", default=".github/workflows/maven-central-release.yml", help="Target path for --setup-workflow.")
    p_apply.add_argument("--working-directory", default=".", help="Subproject directory for --setup-workflow.")
    p_apply.add_argument("-y", "--yes", action="store_true", help="Skip interactive confirmation prompts when editing/writing files.")
    p_apply.set_defaults(func=_cmd_apply)

    # inspect
    p_inspect = sub.add_parser("inspect", help="Display non-secret metadata from an encrypted vault.")
    p_inspect.add_argument("--vault", default=str(DEFAULT_VAULT_PATH), help="Path to encrypted vault file.")
    p_inspect.add_argument("--vault-password", help="Vault master password (or set MAVEN_CENTRAL_VAULT_PASSWORD).")
    p_inspect.add_argument("--check-keyserver", action="store_true", help="Verify public key presence on the keyserver.")
    p_inspect.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "apply":
        args.host_explicit = args.host is not None
        if args.host is None:
            args.host = "github.com"
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
