#!/usr/bin/env python3
"""
Multi-Tenant Forced-Command Dispatcher for `/usr/local/bin/nsp-xr30-passive-v2`
(`nsp-passive-v2-dispatch.py`)

Supports BOTH:
  - Multi-customer shared relays/exits via `SSH_ORIGINAL_COMMAND="nsp-xr30-passive-v2 <cid>"`
    (resolves `/etc/nsp-outer-ro/tenants.d/<cid>.json` strictly and reads its bound `role`).
  - Legacy zero-arg `SSH_ORIGINAL_COMMAND="nsp-xr30-passive-v2"` when only 1 tenant exists.
Never accepts arbitrary paths, shell metacharacters, or `xr30-fsx` / `fsx`.
"""
import argparse
import json
import os
import re
import sys

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
FORBIDDEN = frozenset({"xr30-fsx", "fsx"})


def fail(role: str, reason: str) -> None:
    sys.stdout.write(json.dumps({"ok": False, "role": role, "reason": reason}, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    sys.exit(0)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-kind", choices=("relay", "exit"), required=True)
    ap.add_argument("--default-role", default="")
    ap.add_argument("--script", required=True)
    ap.add_argument("--tenants-dir", default="/etc/nsp-outer-ro/tenants.d")
    args = ap.parse_args()

    allowed_roles = ("R1", "R2") if args.node_kind == "relay" else ("E1", "E2")
    fallback_role = args.default_role if args.default_role in allowed_roles else allowed_roles[0]
    tdir = args.tenants_dir

    if not os.path.isdir(tdir) or os.path.islink(tdir):
        fail(fallback_role, "tenants_dir_missing")

    orig = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip().split()
    target_path = ""
    if len(orig) == 2 and orig[0] == "nsp-xr30-passive-v2":
        cid = orig[1].strip().lower()
        if not CID_RE.fullmatch(cid) or cid in FORBIDDEN:
            fail(fallback_role, "tenant_cid_forbidden")
        cand = os.path.join(tdir, f"{cid}.json")
        if os.path.islink(cand) or not os.path.isfile(cand):
            fail(fallback_role, "tenant_cfg_not_found")
        target_path = cand
    elif len(orig) <= 1 and (not orig or orig[0] == "nsp-xr30-passive-v2"):
        cands = []
        for fn in sorted(os.listdir(tdir)):
            if not fn.endswith(".json"):
                continue
            cid = fn[:-5]
            if not CID_RE.fullmatch(cid) or cid in FORBIDDEN:
                continue
            p = os.path.join(tdir, fn)
            if not os.path.islink(p) and os.path.isfile(p):
                cands.append(p)
        if len(cands) == 0:
            fail(fallback_role, "stage4_single_tenant_cfg_not_ready")
        if len(cands) > 1:
            fail(fallback_role, "multi_tenant_cid_required")
        target_path = cands[0]
    else:
        fail(fallback_role, "passive_command_invalid")

    try:
        with open(target_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        cfg_role = str(cfg.get("role") or "").strip()
    except Exception:
        fail(fallback_role, "tenant_cfg_corrupt")

    if cfg_role not in allowed_roles:
        fail(fallback_role, "tenant_cfg_role_invalid")

    os.environ["SSH_ORIGINAL_COMMAND"] = "nsp-xr30-passive-v2"
    os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", "-B", args.script, "--expected-role", cfg_role, "--config", target_path])


if __name__ == "__main__":
    main()
