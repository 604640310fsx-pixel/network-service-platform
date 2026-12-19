#!/usr/bin/env python3
"""
Four-End Per-Tenant Passive Config Registration Forced-Command Handler
(`nsp-four-end-tenant-register.py`)

Strictly matches `syncStage3FourEndRegistrationLive` (`nsp_xr30_four_end_tenant_register_v1`):
  - Writes ONLY `<tenants-dir>/<client_id>.json` atomically with `0600` mode inside `0700` dir.
  - Refuses symlinks, path traversal, forbidden legacy client IDs (`xr30-fsx`), role mismatches,
    JSON schema mismatches, and SHA-256 mismatches.
  - Never touches shared x-ui databases, active customer rules, default routes, or firewalls.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import uuid

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
UUID_RE = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
FORBIDDEN_CIDS = frozenset({"xr30-fsx", "fsx"})
MAX_STDIN_BYTES = 128 * 1024


def _emit(obj: dict, rc: int = 0) -> int:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="Fail-closed 4-end per-tenant tenants.d/<cid>.json registrar")
    ap.add_argument("--role", required=True, choices=("R1", "R2", "E1", "E2", "RELAY", "EXIT"))
    ap.add_argument("--tenants-dir", required=True, help="Locked 0700 tenants.d directory")
    args = ap.parse_args()

    try:
        raw_in = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if not raw_in or len(raw_in) > MAX_STDIN_BYTES:
            return _emit({"ok": False, "reason": "stdin_size_invalid"}, 2)
        req = json.loads(raw_in.decode("utf-8"))
        if (
            not isinstance(req, dict)
            or req.get("schema_version") != 1
            or req.get("kind") != "nsp_xr30_four_end_tenant_register_v1"
        ):
            return _emit({"ok": False, "reason": "register_kind_invalid"}, 2)

        role = str(req.get("role") or "").strip()
        role_allowed = (
            (args.role == "RELAY" and role in ("R1", "R2"))
            or (args.role == "EXIT" and role in ("E1", "E2"))
            or role == args.role
        )
        if not role_allowed:
            return _emit({"ok": False, "reason": "register_role_mismatch"}, 2)

        cid = str(req.get("client_id") or "").strip().lower()
        if not CID_RE.fullmatch(cid) or cid in FORBIDDEN_CIDS:
            return _emit({"ok": False, "reason": "register_client_id_forbidden"}, 2)

        os_obj = req.get("order_scope")
        if (
            not isinstance(os_obj, dict)
            or isinstance(os_obj.get("account_id"), bool)
            or not isinstance(os_obj.get("account_id"), int)
            or os_obj["account_id"] < 1
            or isinstance(os_obj.get("generation"), bool)
            or not isinstance(os_obj.get("generation"), int)
            or os_obj["generation"] < 1
            or not UUID_RE.fullmatch(str(os_obj.get("delivery_id") or "").strip().lower())
        ):
            return _emit({"ok": False, "reason": "register_order_scope_invalid"}, 2)

        want_sha = str(req.get("config_sha256") or "").strip().lower()
        raw_cfg = req.get("config_raw_utf8")
        if not HEX64_RE.fullmatch(want_sha) or not isinstance(raw_cfg, str) or len(raw_cfg) > 65536:
            return _emit({"ok": False, "reason": "register_payload_invalid"}, 2)

        raw_bytes = raw_cfg.encode("utf-8")
        if hashlib.sha256(raw_bytes).hexdigest() != want_sha:
            return _emit({"ok": False, "reason": "register_sha256_mismatch"}, 2)

        cfg_doc = json.loads(raw_cfg)
        expected_kind = "nsp_outer_relay_ro_idle_cfg_v1" if role in ("R1", "R2") else "nsp_outer_exit_ro_idle_cfg_v1"
        if (
            not isinstance(cfg_doc, dict)
            or cfg_doc.get("schema_version") != 1
            or cfg_doc.get("kind") != expected_kind
            or cfg_doc.get("role") != role
            or cfg_doc.get("client_id") != cid
            or cfg_doc.get("order_scope") != os_obj
        ):
            return _emit({"ok": False, "reason": "register_cfg_schema_mismatch"}, 2)

        tenants_dir = os.path.normpath(os.path.abspath(args.tenants_dir))
        os.makedirs(tenants_dir, mode=0o700, exist_ok=True)
        os.chmod(tenants_dir, 0o700)
        st_d = os.lstat(tenants_dir)
        if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != os.getuid():
            return _emit({"ok": False, "reason": "tenants_dir_untrusted"}, 2)

        target_path = os.path.join(tenants_dir, f"{cid}.json")
        req_cfg_path = str(req.get("config_path") or "").strip()
        if req_cfg_path and os.path.normpath(req_cfg_path) != target_path:
            return _emit({"ok": False, "reason": "register_target_path_mismatch"}, 2)
        if os.path.islink(target_path):
            return _emit({"ok": False, "reason": "target_symlink_forbidden"}, 2)

        # Ensure per-tenant exit passive/rec subdirs exist (0700) if exit role
        if role in ("E1", "E2"):
            for k in ("passive_recorder_state_dir", "exit_rec_dir"):
                d_val = str(cfg_doc.get(k) or "").strip()
                if d_val and os.path.isabs(d_val) and ".." not in d_val.split("/") and d_val.endswith(f"/{cid}"):
                    os.makedirs(d_val, mode=0o700, exist_ok=True)
                    os.chmod(d_val, 0o700)

        tmp_path = os.path.join(tenants_dir, f".reg_{os.getpid()}_{uuid.uuid4().hex[:8]}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd, 0o600)
            off = 0
            while off < len(raw_bytes):
                off += os.write(fd, raw_bytes[off:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(tmp_path, target_path)
            os.chmod(target_path, 0o600)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

        # Strict disk readback SHA-256 verification
        rfd = os.open(target_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            rb = os.read(rfd, len(raw_bytes) + 16)
        finally:
            os.close(rfd)
        rb_sha = hashlib.sha256(rb).hexdigest()
        if rb_sha != want_sha:
            return _emit({"ok": False, "reason": "register_readback_sha_mismatch"}, 2)

        return _emit({
            "ok": True,
            "role": role,
            "client_id": cid,
            "order_scope": os_obj,
            "config_path": target_path,
            "config_sha256": rb_sha,
        }, 0)
    except Exception as exc:
        return _emit({"ok": False, "reason": str(exc)[:120]}, 2)


if __name__ == "__main__":
    raise SystemExit(main())
