"""Debounced filesystem monitoring with periodic full reconciliation."""

from __future__ import annotations

import logging
import signal
import sqlite3
import threading
import time
from pathlib import Path

from .db import Database
from .indexer import Indexer
from .registry import Registry, language
from .security import excluded


def synchronize(db: Database, force: bool = False) -> list[dict]:
    return [Indexer(db).scan(repo["id"], force=force) for repo in Registry(db).list()]


def watch(db: Database, *, stop: threading.Event | None = None, poll_only: bool = False) -> dict:
    stop = stop or threading.Event()
    repos = Registry(db).list()
    if not repos:
        raise ValueError("No repositories registered")
    pending = {}
    mutex = threading.Lock()
    observer = None
    backend = "polling"
    try:
        if poll_only:
            raise ImportError
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        class Handler(FileSystemEventHandler):
            def __init__(self, repo):
                self.repo = repo

            def on_any_event(self, event):
                if event.event_type in {"opened", "closed_no_write"}:
                    return
                root = Path(self.repo["root"])
                event_paths = [event.src_path]
                dest = getattr(event, "dest_path", None)
                if dest:
                    event_paths.append(dest)
                matched = False
                for raw_path in event_paths:
                    try:
                        relative = Path(raw_path).relative_to(root)
                    except ValueError:
                        # Backends may report alternate forms of the same
                        # path (/var vs /private/var on macOS, 8.3 short
                        # names on Windows); resolve before giving up.
                        try:
                            relative = Path(raw_path).resolve().relative_to(root.resolve())
                        except (ValueError, OSError):
                            continue
                    git_event = relative.as_posix() in {
                        ".git/HEAD",
                        ".git/index",
                        ".git/packed-refs",
                    } or relative.as_posix().startswith(".git/refs/")
                    if git_event or (
                        not excluded(relative, db.settings.exclusions)
                        and (event.is_directory or language(relative) != "unknown")
                    ):
                        matched = True
                        break
                if not matched:
                    return
                with mutex:
                    pending[self.repo["id"]] = time.monotonic()

        observer = Observer()
        for repo in repos:
            observer.schedule(Handler(repo), repo["root"], recursive=True)
        observer.start()
        backend = "watchdog"
    except ImportError:
        logging.getLogger("jxpi").warning("watchdog_unavailable using periodic reconciliation")
    old_handlers = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, lambda *_: stop.set())
    scans = 0
    failures = 0
    # Backdate the last full scan by one reconciliation interval so
    # the first loop iteration always reconciles, even on hosts whose
    # monotonic clock (uptime) is below reconciliation_seconds (OBS-5).
    last_full = time.monotonic() - db.settings.reconciliation_seconds
    try:
        while not stop.is_set():
            current = time.monotonic()
            with mutex:
                ready = [
                    key
                    for key, value in pending.items()
                    if current - value >= db.settings.debounce_seconds
                ]
                for key in ready:
                    pending.pop(key, None)
            if current - last_full >= db.settings.reconciliation_seconds:
                ready = list(dict.fromkeys([*ready, *[r["id"] for r in repos]]))
                last_full = current
            for repo_id in ready:
                if stop.is_set():
                    break
                try:
                    Indexer(db).scan(repo_id)
                    scans += 1
                except (ValueError, OSError, TimeoutError, sqlite3.Error):
                    failures += 1
                    logging.getLogger("jxpi").exception(
                        "watch_scan_failed repository_id=%s", repo_id
                    )
            stop.wait(min(db.settings.debounce_seconds, 0.25))
    finally:
        if observer:
            observer.stop()
            observer.join(timeout=10)
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
    return {"backend": backend, "scans": scans, "failures": failures, "stopped": True}
