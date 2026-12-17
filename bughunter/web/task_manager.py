"""In-memory task manager for the Web UI backend."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import deque
from datetime import datetime
from typing import Any
from uuid import uuid4

from bughunter.config.settings import WEB_TASKS_FILE, ensure_dirs
from bughunter.web.schemas import TaskCreateRequest, TaskEvent, TaskRecord, TaskSummary

_TERMINAL_STATUSES = {"completed", "failed", "stopped"}


class WebTaskManager:
    """Manage background task state and event streams."""

    def __init__(self) -> None:
        self._tasks: dict[str, TaskRecord] = {}
        self._history: dict[str, deque[TaskEvent]] = {}
        self._history_seqs: dict[str, deque[int]] = {}
        self._next_seq: dict[str, int] = {}
        self._subscribers: dict[str, set[asyncio.Queue[tuple[int, TaskEvent]]]] = {}
        self._running: dict[str, asyncio.Task] = {}
        self._active_agents: dict[str, Any] = {}
        self._storage_path = WEB_TASKS_FILE
        self._load_state()

    def create_task(self, request: TaskCreateRequest) -> TaskRecord:
        task_id = f"task_{uuid4().hex[:12]}"
        record = TaskRecord(
            task_id=task_id,
            command=request.command,
            target=request.target,
            status="pending",
            resume=request.resume,
            snapshot_id=request.snapshot_id,
            options=request.options,
        )
        self._tasks[task_id] = record
        self._history[task_id] = deque(maxlen=500)
        self._history_seqs[task_id] = deque(maxlen=500)
        self._next_seq[task_id] = 0
        self._subscribers[task_id] = set()
        self.publish(
            task_id, "task_created", {"command": request.command, "target": request.target}
        )
        self._save_state()
        return record

    def get_task(self, task_id: str) -> TaskRecord | None:
        return self._tasks.get(task_id)

    def list_tasks(self) -> list[TaskRecord]:
        return list(self._tasks.values())

    def publish(self, task_id: str, event: str, payload: dict) -> None:
        evt = TaskEvent(event=event, task_id=task_id, payload=payload)
        seq = self._next_seq.get(task_id, 0) + 1
        self._next_seq[task_id] = seq
        self._history.setdefault(task_id, deque(maxlen=500)).append(evt)
        self._history_seqs.setdefault(task_id, deque(maxlen=500)).append(seq)
        for queue in list(self._subscribers.get(task_id, ())):
            queue.put_nowait((seq, evt))
        self._save_state()

    def set_restoring(self, task_id: str, *, snapshot_id: str | None = None) -> None:
        record = self._tasks[task_id]
        record.status = "restoring"
        self.publish(
            task_id,
            "task_restoring",
            {"status": record.status, "snapshot_id": snapshot_id or record.snapshot_id or ""},
        )

    def set_running(self, task_id: str) -> None:
        record = self._tasks[task_id]
        record.status = "running"
        record.started_at = datetime.now().isoformat()
        self.publish(task_id, "task_started", {"status": record.status})

    def set_completed(
        self,
        task_id: str,
        latest_message: str | None = None,
        summary: dict | TaskSummary | None = None,
    ) -> None:
        record = self._tasks[task_id]
        record.status = "completed"
        record.completed_at = datetime.now().isoformat()
        record.latest_message = latest_message
        if summary is not None:
            record.summary = summary if isinstance(summary, TaskSummary) else TaskSummary(**summary)
        payload = {"status": record.status, "message": latest_message or ""}
        if record.summary is not None:
            payload["summary"] = record.summary.model_dump(mode="json")
        self.publish(task_id, "task_completed", payload)

    def set_failed(self, task_id: str, error: str) -> None:
        record = self._tasks[task_id]
        record.status = "failed"
        record.completed_at = datetime.now().isoformat()
        record.error = error
        record.latest_message = error
        self.publish(task_id, "task_failed", {"status": record.status, "error": error})

    def set_stopped(self, task_id: str) -> None:
        record = self._tasks[task_id]
        if record.status in _TERMINAL_STATUSES:
            return
        record.status = "stopped"
        record.completed_at = datetime.now().isoformat()
        self.publish(task_id, "task_stopped", {"status": record.status})

    def update_progress(
        self, task_id: str, *, phase: str | None = None, message: str | None = None
    ) -> None:
        record = self._tasks[task_id]
        if phase:
            record.latest_phase = phase
        if message:
            record.latest_message = message
        self._save_state()

    async def stream_events(self, task_id: str):
        sub_queue: asyncio.Queue[tuple[int, TaskEvent]] = asyncio.Queue()
        subscribers = self._subscribers.setdefault(task_id, set())
        subscribers.add(sub_queue)
        last_seq = 0
        try:
            history = list(self._history.get(task_id, ()))
            history_seqs = list(self._history_seqs.get(task_id, ()))
            for seq, item in zip(history_seqs, history):
                last_seq = max(last_seq, seq)
                yield item

            while True:
                record = self._tasks.get(task_id)
                if record and record.status in _TERMINAL_STATUSES and sub_queue.empty():
                    break
                try:
                    seq, item = await asyncio.wait_for(sub_queue.get(), timeout=0.5)
                    if seq > last_seq:
                        last_seq = seq
                        yield item
                except (asyncio.TimeoutError, TimeoutError):
                    # In Python 3.10 asyncio.wait_for raises asyncio.TimeoutError (merged with
                    # built-in TimeoutError starting from 3.11). Catch both to keep streaming
                    # loop working across Python versions.
                    continue
        finally:
            subscribers.discard(sub_queue)

    def bind_runtime_task(self, task_id: str, task: asyncio.Task) -> None:
        self._running[task_id] = task

    def bind_agent(self, task_id: str, agent: Any) -> None:
        self._active_agents[task_id] = agent

    def unbind_agent(self, task_id: str) -> None:
        self._active_agents.pop(task_id, None)

    def steer_task(self, task_id: str, message: str) -> bool:
        record = self._tasks.get(task_id)
        if record is None or record.status in _TERMINAL_STATUSES:
            return False
        agent = self._active_agents.get(task_id)
        if agent is None or not hasattr(agent, "push_steer"):
            return False
        agent.push_steer(message)
        self.publish(task_id, "task_steer", {"message": message.strip()})
        return True

    async def stop_task(self, task_id: str) -> bool:
        record = self._tasks.get(task_id)
        if record is None or record.status in _TERMINAL_STATUSES:
            return False
        task = self._running.get(task_id)
        if task is None or task.done():
            return False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        self.set_stopped(task_id)
        return True

    def _save_state(self) -> None:
        ensure_dirs()
        payload = {
            "tasks": [task.model_dump(mode="json") for task in self._tasks.values()],
            "history": {
                task_id: [event.model_dump(mode="json") for event in history]
                for task_id, history in self._history.items()
            },
        }
        self._storage_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def _load_state(self) -> None:
        ensure_dirs()
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._storage_path.exists():
            return
        try:
            raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return

        for item in raw.get("tasks", []):
            record = TaskRecord(**item)
            self._tasks[record.task_id] = record
            self._subscribers[record.task_id] = set()

        for task_id, items in raw.get("history", {}).items():
            events = [TaskEvent(**item) for item in items]
            self._history[task_id] = deque(events, maxlen=500)
            self._history_seqs[task_id] = deque(range(1, len(events) + 1), maxlen=500)
            self._next_seq[task_id] = len(events)
            self._subscribers.setdefault(task_id, set())
