#!/usr/bin/env python3
import os
import sys

WS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = "__BASE_DIR__"
RUNNER = os.path.join("__RUNNER_BASE_DIR__", "bin", "vip_diag_runner.py")
if not os.path.isfile(RUNNER):
    RUNNER = os.path.join(BASE_DIR, "bin", "vip_diag_runner.py")
os.environ["LIVE_GUARDIAN_HOME"] = BASE_DIR
PY_BIN = "/usr/bin/python3" if os.access("/usr/bin/python3", os.X_OK) else sys.executable
os.execv(PY_BIN, [PY_BIN, "-I", "-B", RUNNER, "--ws", WS_DIR, *sys.argv[1:]])
