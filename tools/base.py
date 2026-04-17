"""
ToolRunner base class for war-crimes analysis tools.

Ported from redteam/osint_dashboard/tools.py with two differences:
- every emitted result is optionally persisted via a callback so analyses
  outlive the SSE stream (evidence workflows demand durable output)
- every tool invocation writes a chain_of_custody entry when a case_id
  and evidence_id are in scope
"""

import shutil
import subprocess
import time
from queue import Queue
from typing import Callable

import db


class ToolRunner:
    def __init__(self, scan_id: str, q: Queue, *,
                 case_id: str | None = None,
                 actor: str = "system",
                 cancel_event=None,
                 on_result: Callable[[str, dict], None] | None = None):
        self.scan_id = scan_id
        self.q = q
        self.case_id = case_id
        self.actor = actor
        self._cancel = cancel_event
        self._on_result = on_result

    @property
    def cancelled(self) -> bool:
        return self._cancel is not None and self._cancel.is_set()

    def _log(self, tool: str, msg: str):
        self.q.put({"type": "log", "tool": tool, "msg": msg})

    def _result(self, tool: str, data: dict, evidence_id: str | None = None):
        self.q.put({"type": "result", "tool": tool, "data": data})
        if self._on_result:
            self._on_result(tool, data)
        if self.case_id:
            db.append_custody(
                self.case_id, evidence_id, self.actor, f"tool.{tool}",
                note=data.get("summary", ""),
                payload={"scan_id": self.scan_id, "keys": sorted(data.keys())},
            )

    def _error(self, tool: str, msg: str):
        self.q.put({"type": "error", "tool": tool, "msg": msg})
        if self.case_id:
            db.append_custody(
                self.case_id, None, self.actor, f"tool.{tool}.error",
                note=msg, payload={"scan_id": self.scan_id},
            )

    def _is_installed(self, cmd: str) -> bool:
        return shutil.which(cmd) is not None

    def _run(self, cmd: list[str], timeout: int = 120) -> tuple[str, str, int]:
        if self.cancelled:
            return "", "Cancelled", -2
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)
            deadline = time.time() + timeout
            while proc.poll() is None:
                if self.cancelled:
                    proc.kill()
                    proc.wait(timeout=3)
                    return "", "Cancelled", -2
                if time.time() > deadline:
                    proc.kill()
                    proc.wait(timeout=3)
                    return "", "Timed out", -1
                time.sleep(0.3)
            stdout = proc.stdout.read() if proc.stdout else ""
            stderr = proc.stderr.read() if proc.stderr else ""
            return stdout, stderr, proc.returncode
        except FileNotFoundError:
            return "", f"Command not found: {cmd[0]}", -1
        except Exception as e:
            return "", str(e), -1
