#!/usr/bin/env python3
"""
Ephemeral SSH Password -> Public-Key Bootstrap Helper (`nsp_ssh_bootstrap.py`)

Zero third-party dependencies (Python 3 stdlib + OpenSSH `SSH_ASKPASS`).
- Never passes passwords on CLI `argv`, never logs passwords, never writes passwords to disk.
- Tests `BatchMode=yes` public-key login first; if already authorized, returns immediately (`already_authorized`).
- When an initial SSH password is supplied (via env/memory), uses a `0700` temporary `SSH_ASKPASS` script
  (`SSH_ASKPASS_REQUIRE=force`, `DISPLAY=nsp:0`) reading from a private subprocess env var to install
  `pubkey_line` into `/root/.ssh/authorized_keys` (`0600`) AND `/etc/dropbear/authorized_keys` (`0600`, on OpenWrt),
  then verifies `BatchMode=yes` public-key login succeeds and wipes the temporary directory in `finally`.
"""
import os
import shlex
import shutil
import subprocess
import tempfile


def resolve_local_ssh_pubkey(ssh_identity_path: str) -> str:
    id_path = os.path.expanduser((ssh_identity_path or "").strip())
    pub_path = id_path if id_path.endswith(".pub") else f"{id_path}.pub"
    if os.path.isfile(pub_path):
        line = open(pub_path, "r", encoding="utf-8").read().strip()
        if line.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
            return line
    if os.path.isfile(id_path):
        line = subprocess.check_output(["ssh-keygen", "-y", "-f", id_path], text=True, timeout=10).strip()
        if line.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
            return line
    raise RuntimeError(f"local_ssh_pubkey_not_found:{pub_path}")


def parse_jump_ssh_spec(jump_ssh: str) -> tuple[str, int]:
    raw = (jump_ssh or "").strip()
    if not raw:
        return "", 22
    if ":" in raw.split("@")[-1]:
        host_part, port_str = raw.rsplit(":", 1)
        try:
            return host_part, int(port_str)
        except ValueError:
            return raw, 22
    return raw, 22


def ensure_ssh_pubkey_installed(
    *,
    ssh_target: str,
    ssh_port: int,
    ssh_identity: str,
    ssh_password: str,
    known_hosts_file: str = "",
    strict_host_key_checking: str = "accept-new",
    jump_ssh: str = "",
    jump_identity: str = "",
    timeout_sec: int = 20,
) -> str:
    """
    Ensures `ssh_identity`'s public key is authorized on `ssh_target`.
    Returns `"already_authorized"` if `BatchMode=yes` already works, or `"bootstrapped_with_password"` after
    installing the public key via ephemeral `SSH_ASKPASS`.
    """
    password = (ssh_password or "").strip("\r\n")
    jump_target, jump_port = parse_jump_ssh_spec(jump_ssh)
    eff_jump_id = os.path.expanduser((jump_identity or ssh_identity).strip())
    base_opts = [
        "-o", "ConnectTimeout=10",
        "-p", str(int(ssh_port)),
    ]
    if known_hosts_file:
        base_opts.extend(["-o", f"UserKnownHostsFile={known_hosts_file}", "-o", f"StrictHostKeyChecking={strict_host_key_checking}"])
    else:
        base_opts.extend(["-o", "StrictHostKeyChecking=accept-new"])
    if jump_target:
        proxy_cmd = (
            f"ssh -o BatchMode=yes -o ConnectTimeout=10 -i {shlex.quote(eff_jump_id)} "
            + (f"-o UserKnownHostsFile={shlex.quote(known_hosts_file)} " if known_hosts_file else "-o StrictHostKeyChecking=accept-new ")
            + f"-p {int(jump_port)} -W %h:%p {shlex.quote(jump_target)}"
        )
        base_opts.extend(["-o", f"ProxyCommand={proxy_cmd}"])

    # 1. Fast check: is public-key BatchMode=yes already working?
    probe = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-i", os.path.expanduser(ssh_identity)] + base_opts + [ssh_target, "true"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout_sec,
    )
    if probe.returncode == 0:
        return "already_authorized"

    if not password:
        stderr_tail = probe.stderr.decode("utf-8", errors="ignore").strip()[-160:]
        raise RuntimeError(f"ssh_pubkey_auth_failed_and_no_initial_password:{stderr_tail}")

    pubkey_line = resolve_local_ssh_pubkey(ssh_identity)
    key_body = " ".join(pubkey_line.split()[:2])

    install_remote_sh = (
        "umask 077; "
        f"KEY_LINE={shlex.quote(pubkey_line)}; "
        f"KEY_BODY={shlex.quote(key_body)}; "
        "if [ -d /etc/dropbear ]; then "
        "  touch /etc/dropbear/authorized_keys && chmod 0600 /etc/dropbear/authorized_keys; "
        "  grep -Fq \"$KEY_BODY\" /etc/dropbear/authorized_keys 2>/dev/null || printf '%s\\n' \"$KEY_LINE\" >> /etc/dropbear/authorized_keys; "
        "fi; "
        "mkdir -p ~/.ssh && chmod 0700 ~/.ssh; "
        "touch ~/.ssh/authorized_keys && chmod 0600 ~/.ssh/authorized_keys; "
        "grep -Fq \"$KEY_BODY\" ~/.ssh/authorized_keys 2>/dev/null || printf '%s\\n' \"$KEY_LINE\" >> ~/.ssh/authorized_keys"
    )

    td = tempfile.mkdtemp(prefix="nsp-askpass-")
    os.chmod(td, 0o700)
    try:
        askpass_p = os.path.join(td, "askpass.sh")
        fd = os.open(askpass_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        try:
            os.fchmod(fd, 0o700)
            os.write(fd, b"#!/bin/sh\nprintf '%s\\n' \"${_NSP_EPH_SSH_PASS:-}\"\n")
        finally:
            os.close(fd)

        child_env = {
            **os.environ,
            "DISPLAY": "nsp:0",
            "SSH_ASKPASS": askpass_p,
            "SSH_ASKPASS_REQUIRE": "force",
            "_NSP_EPH_SSH_PASS": password,
        }
        boot = subprocess.run(
            [
                "ssh",
                "-o", "BatchMode=no",
                "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=password,keyboard-interactive",
                "-o", "NumberOfPasswordPrompts=1",
            ]
            + base_opts
            + [ssh_target, install_remote_sh],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=child_env,
            timeout=timeout_sec,
        )
        if boot.returncode != 0:
            err_tail = boot.stderr.decode("utf-8", errors="ignore").strip()[-160:]
            raise RuntimeError(f"ssh_initial_password_bootstrap_failed:{err_tail}")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    verify = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-i", os.path.expanduser(ssh_identity)] + base_opts + [ssh_target, "true"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout_sec,
    )
    if verify.returncode != 0:
        raise RuntimeError("ssh_pubkey_verify_after_bootstrap_failed")
    return "bootstrapped_with_password"
