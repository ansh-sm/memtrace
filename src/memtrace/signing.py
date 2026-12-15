"""Gateway-owned Ed25519 keys and public verification."""

import hashlib
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from memtrace.canonical import encode
from memtrace.entry import Entry, hex_value
from memtrace.log import LogError, sync_parent

_WINDOWS_ACL = """
$ErrorActionPreference = 'Stop'
$path = $env:MEMTRACE_ACL_PATH
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$directory = [System.IO.Directory]::Exists($path)
if ($env:MEMTRACE_ACL_INIT -eq '1') {
    if ($directory) {
        $acl = [System.Security.AccessControl.DirectorySecurity]::new()
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
        )
    } else {
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'Allow'
        )
    }
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule($rule)
    if ($directory) {
        [System.IO.Directory]::SetAccessControl($path, $acl)
    } else {
        [System.IO.File]::SetAccessControl($path, $acl)
    }
}
if ($directory) {
    $acl = [System.IO.Directory]::GetAccessControl($path)
} else {
    $acl = [System.IO.File]::GetAccessControl($path)
}
$type = [System.Security.Principal.SecurityIdentifier]
$rules = @($acl.GetAccessRules($true, $true, $type))
if ($acl.GetOwner($type) -ne $sid -or $rules.Count -eq 0) { exit 1 }
foreach ($rule in $rules) {
    if ($rule.IdentityReference -ne $sid -or $rule.AccessControlType -ne 'Allow') { exit 1 }
}
if (-not $acl.AreAccessRulesProtected) {
    exit 1
}
"""
_LAB_SEED_PREFIX = b"memtrace-lab-v1\0"


def lab_seed(seed: int) -> bytes:
    """Public deterministic test material with a marker reserved from operator keys."""
    digest = hashlib.sha256(b"memtrace:public-lab-signing:v1\0" + encode(seed)).digest()
    return _LAB_SEED_PREFIX + digest[: 32 - len(_LAB_SEED_PREFIX)]


def default_key_path() -> Path:
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if not local or not Path(local).is_absolute():
            raise LogError("LOCALAPPDATA must identify the local user profile")
        base = Path(local)
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "memtrace" / "gateway.key"


def _outside_worktree(path: Path) -> Path:
    if path.is_symlink():
        raise LogError("gateway key path cannot be a symbolic link")
    resolved = path.resolve()
    for candidate in (path.absolute(), resolved):
        if any(os.path.lexists(parent / ".git") for parent in candidate.parents):
            raise LogError("gateway key must be outside every Git worktree")
    return resolved


def _check_access(path: Path, *, initialize: bool = False) -> None:
    if sys.platform == "win32":
        env = {
            **os.environ,
            "MEMTRACE_ACL_PATH": str(path),
            "MEMTRACE_ACL_INIT": "1" if initialize else "0",
        }
        powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / (
            r"System32\WindowsPowerShell\v1.0\powershell.exe"
        )
        try:
            result = subprocess.run(
                [
                    str(powershell),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    _WINDOWS_ACL,
                ],
                env=env,
                capture_output=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LogError("unable to check the gateway key ACL") from exc
        if result.returncode:
            raise LogError("gateway key ACL must allow only the current Windows user")
    else:
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise LogError(
                "gateway key directory and file must be private to the current user"
            )


class PublicVerifier:
    def __init__(self, public_key_hex: str) -> None:
        self._key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(hex_value(public_key_hex, 64, "public key"))
        )

    def check(self, digest: str, signature: str) -> None:
        try:
            self._key.verify(bytes.fromhex(signature), bytes.fromhex(digest))
        except InvalidSignature as exc:
            raise LogError("invalid gateway signature") from exc

    def check_entry(self, entry: Entry) -> None:
        self.check(entry.entry_hash, entry.gateway_signature)


class GatewayKey:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        if private_key.private_bytes_raw().startswith(_LAB_SEED_PREFIX):
            raise LogError("lab signing material cannot be loaded as an operator key")
        self._key = private_key

    @classmethod
    def generate(cls, path: Path | None = None) -> Self:
        target = _outside_worktree(path if path is not None else default_key_path())
        try:
            target.parent.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            _check_access(target.parent)
        else:
            _check_access(target.parent, initialize=True)
        private_key = Ed25519PrivateKey.generate()
        key = cls(private_key)
        # Exclusive creation protects an existing identity from replacement.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if sys.platform == "win32":
            flags |= os.O_BINARY
        fd = os.open(target, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            _check_access(target, initialize=True)
            stream.write(private_key.private_bytes_raw())
            stream.flush()
            os.fsync(stream.fileno())
        sync_parent(target)
        return key

    @classmethod
    def load(cls, path: Path | None = None) -> Self:
        target = _outside_worktree(path if path is not None else default_key_path())
        _check_access(target.parent)
        if not target.is_file():
            raise LogError("gateway key file is absent or invalid")
        _check_access(target)
        with target.open("rb") as stream:
            raw = stream.read(33)
        if len(raw) != 32:
            raise LogError("gateway key file must contain one Ed25519 seed")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    @property
    def public_hex(self) -> str:
        return self._key.public_key().public_bytes_raw().hex()

    def sign(self, digest: str) -> str:
        return self._key.sign(bytes.fromhex(hex_value(digest, 64, "digest"))).hex()


class LabKey:
    """Public-derived in-memory signer. Has no operator storage interface."""

    def __init__(self, seed: int) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(lab_seed(seed))

    @property
    def public_hex(self) -> str:
        return self._key.public_key().public_bytes_raw().hex()

    def sign(self, digest: str) -> str:
        return self._key.sign(bytes.fromhex(hex_value(digest, 64, "digest"))).hex()
