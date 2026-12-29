"""Thread-affine warm pool of Playwright BrowserSessions with hung-thread protection (T0.11)."""
from __future__ import annotations

import logging
import queue
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from ..domain.vault import Vault
from .session import BrowserSession

log = logging.getLogger(__name__)

DEFAULT_CALL_TIMEOUT_S = 45.0
MAX_HUNG_THREADS = 4
SessionFactory = Callable[[str, str, Vault, dict[str, Any] | None], BrowserSession]


class BrowserBusyError(RuntimeError):
    """Raised when per-user, server-wide, or hung-thread browser capacity limits are reached (G65)."""


class _SessionThread:
    """Single owner thread for one Playwright sync_api BrowserSession (preserves greenlet affinity)."""

    def __init__(
        self,
        session_id: str,
        *,
        on_hung: Callable[[], None] | None = None,
        on_hung_exit: Callable[[], None] | None = None,
    ):
        self._q: queue.Queue[tuple[Callable[[], Any], threading.Event, list[Any]] | None] = queue.Queue()
        self._lock = threading.Lock()
        self._closed = False
        self._stuck = False
        self._on_hung = on_hung
        self._on_hung_exit = on_hung_exit
        self._thread = threading.Thread(target=self._loop, daemon=True, name=f"pw-{session_id[:12]}")
        self._thread.start()

    @property
    def stuck(self) -> bool:
        with self._lock:
            return self._stuck

    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def _loop(self) -> None:
        try:
            while True:
                item = self._q.get()
                if item is None:
                    return
                fn, done, box = item
                try:
                    box.append((True, fn()))
                except BaseException as exc:
                    box.append((False, exc))
                finally:
                    done.set()
        finally:
            with self._lock:
                was_stuck = self._stuck
            if was_stuck and self._on_hung_exit is not None:
                self._on_hung_exit()

    def call(self, fn: Callable[[], Any], timeout: float = DEFAULT_CALL_TIMEOUT_S) -> Any:
        with self._lock:
            if self._closed:
                raise RuntimeError("browser session thread is closed")
            done = threading.Event()
            box: list[Any] = []
            self._q.put((fn, done, box))
        if not done.wait(timeout=timeout):
            notify_hung = False
            with self._lock:
                if not self._stuck:
                    self._stuck = True
                    notify_hung = True
            if notify_hung and self._on_hung is not None:
                self._on_hung()
            self.stop(wait=False)
            raise TimeoutError(f"browser session call timed out after {timeout:.1f}s")
        ok, val = box[0]
        if not ok:
            raise val
        return val

    def stop(self, *, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            is_stuck = self._stuck
        self._q.put(None)
        if wait and not is_stuck:
            self._thread.join(timeout=5.0)


class _WarmEntry:
    def __init__(
        self,
        session_id: str,
        ws_url: str,
        proxy_url: str,
        *,
        on_hung: Callable[[], None] | None = None,
        on_hung_exit: Callable[[], None] | None = None,
    ):
        self.session_id = session_id
        self.ws_url = ws_url
        self.proxy_url = proxy_url
        self.thread = _SessionThread(session_id, on_hung=on_hung, on_hung_exit=on_hung_exit)
        self.session: BrowserSession | None = None
        self.run_lock = threading.Lock()
        self.last_used = time.monotonic()
        self.dead = False

    def close(self) -> None:
        with self.run_lock:
            sess = self.session
            self.session = None
            is_dead = self.dead or self.thread.stuck or self.thread.is_closed()
            if sess is not None and not is_dead:
                try:
                    self.thread.call(sess.close)
                except Exception:
                    log.debug("warm browser session close failed for %s", self.session_id, exc_info=True)
                    self.dead = True
                    is_dead = True
            self.thread.stop(wait=not is_dead)


class WarmSessionPool:
    """Bounded, TTL-evicted pool of thread-affine warm Playwright BrowserSessions keyed by session_id."""

    def __init__(
        self,
        *,
        max_sessions: int = 2,
        idle_ttl_s: float = 300.0,
        call_timeout_s: float = DEFAULT_CALL_TIMEOUT_S,
        max_hung_threads: int = MAX_HUNG_THREADS,
    ):
        self._max = max(1, max_sessions)
        self._ttl = max(1.0, idle_ttl_s)
        self._call_timeout_s = max(0.01, float(call_timeout_s))
        self._max_hung = max(1, int(max_hung_threads))
        self._lock = threading.Lock()
        self._hung_threads = 0
        self._entries: OrderedDict[str, _WarmEntry] = OrderedDict()

    @property
    def hung_threads(self) -> int:
        with self._lock:
            return self._hung_threads

    def _inc_hung(self) -> None:
        with self._lock:
            self._hung_threads += 1

    def _dec_hung(self) -> None:
        with self._lock:
            self._hung_threads = max(0, self._hung_threads - 1)

    def _collect_stale_locked(self, now: float, *, keep: str = "") -> list[_WarmEntry]:
        stale: list[_WarmEntry] = []
        for sid in [k for k, e in self._entries.items() if k != keep and (now - e.last_used) > self._ttl]:
            stale.append(self._entries.pop(sid))
        while len(self._entries) > self._max:
            oldest_sid = next((k for k in self._entries if k != keep), None)
            if oldest_sid is None:
                break
            stale.append(self._entries.pop(oldest_sid))
        return stale

    def _acquire_entry(self, session_id: str, ws_url: str, proxy_url: str) -> tuple[_WarmEntry, list[_WarmEntry]]:
        now = time.monotonic()
        to_close: list[_WarmEntry] = []
        with self._lock:
            entry = self._entries.get(session_id)
            if entry is not None and (
                entry.dead or entry.thread.is_closed() or entry.ws_url != ws_url or entry.proxy_url != proxy_url
            ):
                to_close.append(self._entries.pop(session_id))
                entry = None
            if entry is None:
                if self._hung_threads >= self._max_hung:
                    raise BrowserBusyError("browser_busy: too many hung browser session threads")
                entry = _WarmEntry(
                    session_id, ws_url, proxy_url,
                    on_hung=self._inc_hung, on_hung_exit=self._dec_hung,
                )
                self._entries[session_id] = entry
            entry.last_used = now
            self._entries.move_to_end(session_id)
            to_close.extend(self._collect_stale_locked(now, keep=session_id))
        return entry, to_close

    def peek_session(self, session_id: str) -> BrowserSession | None:
        """Return a live warm session without acquiring `run_lock` (safe for thread-safe pause queues)."""
        with self._lock:
            entry = self._entries.get(session_id)
            if entry is None or entry.dead or entry.thread.is_closed():
                return None
            return entry.session

    def execute(
        self,
        session_id: str,
        ws_url: str,
        proxy_url: str,
        vault: Vault,
        storage_state: dict[str, Any] | None,
        factory: SessionFactory,
        fn: Callable[[BrowserSession], Any],
        *,
        call_timeout_s: float | None = None,
    ) -> Any:
        entry, to_close = self._acquire_entry(session_id, ws_url, proxy_url)
        if to_close:
            threading.Thread(
                target=lambda dead_list=to_close: [d.close() for d in dead_list],
                daemon=True,
                name="pw-evict",
            ).start()
        timeout = self._call_timeout_s if call_timeout_s is None else max(0.01, float(call_timeout_s))
        try:
            with entry.run_lock:
                def _run_on_owner() -> Any:
                    if entry.session is None:
                        bs = factory(ws_url, proxy_url, vault, storage_state)
                        bs.open()
                        entry.session = bs
                    return fn(entry.session)

                result = entry.thread.call(_run_on_owner, timeout=timeout)
                entry.last_used = time.monotonic()
                return result
        except (ValueError, KeyError):
            raise
        except TimeoutError:
            entry.dead = True
            sess = entry.session
            if sess is not None and hasattr(sess, "force_abort"):
                sess.force_abort()
            self.evict(session_id)
            raise
        except Exception:
            self.evict(session_id)
            raise

    def evict(self, session_id: str) -> None:
        with self._lock:
            entry = self._entries.pop(session_id, None)
        if entry is not None:
            entry.close()

    def close_all(self) -> None:
        with self._lock:
            entries = list(self._entries.values())
            self._entries.clear()
        for entry in entries:
            entry.close()
