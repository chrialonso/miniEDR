import os
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from dataclasses import dataclass, asdict
from typing import Optional
import sqlite3
from db.db import db_connect
from ui.log_queue import post_log
import queue
import threading
import time
from uuid import uuid4
import xml.etree.ElementTree as et

SYSMON_LOG: str = "Microsoft-Windows-Sysmon/Operational"
COLLECTOR_DIR: str = os.path.dirname(os.path.abspath(__file__)) 
SPOOL_DIR: str = os.path.join(COLLECTOR_DIR, "spool")

# Data that was collected by the collector go here to be later 
# taken by the parser
INBOX_DIR: str = os.path.join(SPOOL_DIR, "inbox")

# Sysmon event ID 1 = ProcessCreate, event ID 3 = NetworkConnect
EVENT_IDS: list[int] = [1,3]

# Tracks the highest EventRecordID that has been collected
# so that the collector run won't get old events
EVENT_RECORD_ID_STATE: str = "stored_event_record_id"
RESUME_RECORD_ID_STATE: str = "sysmon_resume_record_id"

NAMESPACE: dict[str, str] = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

@dataclass
class SpoolRecord:
    event_id: int
    event_record_id: Optional[int]
    time_retrieved: str
    xml: str
    channel: str = SYSMON_LOG

    def to_json(self):
        return json.dumps(asdict(self), ensure_ascii = False)

def ensure_dirs() -> None:
    os.makedirs(INBOX_DIR, exist_ok = True)

def build_query() -> str:
    id_filter = " or ".join(f"EventID={event_id}" for event_id in EVENT_IDS)
    return f"*[System[({id_filter})]]"

def extract_event_record_id(xml: str) -> Optional[int]:
    start_tag: str = "<EventRecordID>"
    end_tag: str = "</EventRecordID>"

    start: int = xml.find(start_tag)
    if start == -1:
        return None
    start += len(start_tag)

    end = xml.find(end_tag, start)
    if end == -1:
        return None

    try:
        return int(xml[start:end].strip())
    except ValueError:
        return None

def xml_to_spool_record(event: str) -> Optional[SpoolRecord]:
    time_retrieved = get_datetime_iso()

    try:
        root = et.fromstring(event)
    except et.ParseError as e:
        post_log(f"[Collector] [Warning] Skipping malformed event XML: {e}")
        return None

    event_id_str = root.findtext("e:System/e:EventID", namespaces = NAMESPACE)
    record_id_str = root.findtext("e:System/e:EventRecordID", namespaces = NAMESPACE)

    if event_id_str is None or record_id_str is None:
        raise ValueError("Event is missing EventID or EventRecordID")

    event_id = int(event_id_str)
    event_record_id = int(record_id_str)

    if event_id not in EVENT_IDS:
        raise ValueError(f"Unexpected EventID: {event_id}")

    return SpoolRecord(event_id = event_id,
                       event_record_id = event_record_id,
                       time_retrieved = time_retrieved,
                       xml = event)

def get_datetime_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec = "seconds")

def get_timestamp_for_filename() -> str:
    filename_timestamp: str = datetime.now(timezone.utc).strftime('%Y-%m-%d-%H-%M-%S')
    return filename_timestamp

def generate_jsonl_filename(event_id) -> str:
    filename = f"eid_{event_id}_{get_timestamp_for_filename()}.jsonl"
    return filename

# Parser may read jsonl files before collector is done writing them
# Appending '.tmp' to the filename ensures that they never get seen until it's done being written
# In the parsing phase, files not ending with '.jsonl' get ignored
def atomic_write_jsonl(inbox_file_path: str, event_records: list[SpoolRecord]) -> None:
    tmp_filename: str = inbox_file_path + ".tmp"

    with open(tmp_filename, "w", encoding = "utf-8") as file:
        for event in event_records:
            file.write(event.to_json() + "\n")

        file.flush()
        os.fsync(file.fileno())

    os.replace(tmp_filename, inbox_file_path)

def state_set(key: str, value: str, conn: sqlite3.Connection) -> None:
    conn.execute("insert into state(key, value) values(?, ?) on conflict(key) do update set value = excluded.value", (key, value))
    conn.commit()


def state_get(key: str, default: str, conn: sqlite3.Connection) -> str:
    row = conn.execute("select value from state where key = ?", (key,)).fetchone()
    if row:
        return row[0]
    else:
        return default

class SysmonCollector:
    def __init__(self, batch_size: int = 200, flush_interval: float = 2.0, queue_size: int = 10000) -> None:
        if batch_size <= 0 or flush_interval <= 0 or queue_size <= 0:
            raise ValueError("Collector settings must be positive")

        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._queue_size = queue_size

        self._queue: queue.Queue[SpoolRecord] = queue.Queue(maxsize = queue_size)

        self._stop_event = threading.Event()
        self._ready = threading.Event()
        self._failed = threading.Event()

        self._callback_lock = threading.Lock()
        self._accepting = False

        self._thread: threading.Thread | None = None
        self._handle = None
        self._bookmark = None
        self._resume_record_id = 0
        self._win32evtlog = None
        
        self._checkpoints: dict[int, int] = {}

    @property
    def is_running(self) -> bool:
        return (self._handle is not None and
                self._thread is not None and
                self._thread.is_alive() and 
                not self._failed.is_set())

    def _fail(self, message: str) -> None:
        self._failed.set()
        post_log(f"[Collector] [Error] {message}")

    def _load_resume_bookmark(self, api) -> None:
        if self._resume_record_id == 0:
            return

        query = f"*[System[EventRecordID={self._resume_record_id}]]"
        with ExitStack() as handles:
            results = api.EvtQuery(SYSMON_LOG, api.EvtQueryChannelPath, query)
            handles.callback(results.Close)
            events = api.EvtNext(results, 1)
            if not events:
                post_log(f"[Collector] [Warning] Resume record {self._resume_record_id} "
                         "is unavailable. Checking retained events against saved checkpoints.")
                return

            event = events[0]
            handles.callback(event.Close)
            self._bookmark = api.EvtCreateBookmark(None)
            api.EvtUpdateBookmark(self._bookmark, event)

    def start(self) -> bool:
        if self._thread is not None:
            return self.is_running

        try:
            import win32evtlog

            self._win32evtlog = win32evtlog

            ensure_dirs()

            self._queue = queue.Queue(maxsize = self._queue_size)

            self._stop_event.clear()
            self._ready.clear()
            self._failed.clear()

            self._thread = threading.Thread(target = self._consumer, name = "sysmon-spool-writer", daemon = False)

            self._thread.start()
            self._ready.wait()

            if self._failed.is_set():
                self.stop()
                return False

            self._load_resume_bookmark(win32evtlog)
            if self._bookmark is None:
                origin = win32evtlog.EvtSubscribeStartAtOldestRecord
            else:
                origin = win32evtlog.EvtSubscribeStartAfterBookmark

            spooled_at_start = self._checkpoints.copy()

            with self._callback_lock:
                self._accepting = True

            self._handle = win32evtlog.EvtSubscribe(
                    SYSMON_LOG,
                    origin | win32evtlog.EvtSubscribeStrict,
                    Query = build_query(),
                    Bookmark = self._bookmark,
                    Callback = self._on_event,
                    Context = spooled_at_start)

            if self._failed.is_set():
                self.stop()
                return False

            post_log("[Collector] Subscription started")
            return True
        except Exception as e:
            self._fail(f"Could not start: {e}")
            self.stop()
            return False

    def _consumer(self) -> None:
        conn: sqlite3.Connection | None = None
        batch: list[SpoolRecord] = []
        last_flush = time.monotonic()

        try:
            conn = db_connect()

            self._checkpoints = {}

            for event_id in EVENT_IDS:
                key = f"{EVENT_RECORD_ID_STATE}_{event_id}"
                saved_value = state_get(key, "0", conn)

                self._checkpoints[event_id] = int(saved_value)

            self._resume_record_id = int(state_get(RESUME_RECORD_ID_STATE, "0", conn))
            self._ready.set()

            while(not self._stop_event.is_set() or not self._queue.empty()):
                try: 
                    record = self._queue.get(timeout = 0.2)

                    if not batch:
                        last_flush = time.monotonic()

                    batch.append(record)

                except queue.Empty:
                    pass

                batch_is_full = len(batch) >= self._batch_size

                flush_is_due = (time.monotonic() - last_flush >= self._flush_interval)

                if batch and (batch_is_full or flush_is_due):
                    self._flush_batch(batch,conn)
                    batch.clear()
                    last_flush = time.monotonic()

            if batch:
                self._flush_batch(batch, conn)

        except Exception as e:
            self._fail(f"Spool writer stopped: {e}")

        finally:
            self._ready.set()

            if conn is not None:
                conn.close()

    def _flush_batch(self, batch: list[SpoolRecord], conn: sqlite3.Connection) -> None:
        next_checkpoints = self._checkpoints.copy()

        for record in batch:
            if record.event_record_id is None:
                raise ValueError("Cannot checkpoint an event without a record ID")

            event_id = record.event_id
            current = next_checkpoints[event_id]
            if record.event_record_id > current:
                next_checkpoints[event_id] = record.event_record_id

        timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d-%H-%M-%S')

        filename = f"sysmon_{timestamp}_{uuid4().hex}.jsonl"
        inbox_file_path = os.path.join(INBOX_DIR, filename)
        atomic_write_jsonl(inbox_file_path, batch)

        # advance the resume position after publishing the entire spool file
        state_rows = []
        for eid, rid in next_checkpoints.items():
            key = f"{EVENT_RECORD_ID_STATE}_{eid}"
            value = str(rid)
            state_rows.append((key, value))

        last_record = batch[-1]
        resume_row = (RESUME_RECORD_ID_STATE, str(last_record.event_record_id))
        state_rows.append(resume_row)

        with conn:
            conn.executemany("insert into state(key, value) values(?, ?) "
                "on conflict(key) DO UPDATE SET value = excluded.value", state_rows)

        self._checkpoints = next_checkpoints
        post_log(f"[Collector] Spooled {len(batch)} events")

    def _on_event(self, action, spooled_at_start, event):
        api = self._win32evtlog

        with self._callback_lock:
            if not self._accepting or self._failed.is_set():
                return 0

            if api is None:
                self._fail("Windows Event Log API is not initialized")
                return 0

            if action == api.EvtSubscribeActionError:
                self._fail(f"Subscription reported Windows error: {event}")
                return 0

            if action != api.EvtSubscribeActionDeliver:
                return 0

            try:
                xml = api.EvtRender(event, api.EvtRenderEventXml)
                record = xml_to_spool_record(xml)

                if record is None:
                    return 0

                if record.event_record_id is None:
                    raise ValueError("Cannot spool an event without a record ID")
                if record.event_record_id <= spooled_at_start[record.event_id]:
                    return 0

                self._queue.put_nowait(record)
            except queue.Full:
                self._fail("Event queue full. Pausing intake until restart/replay")
            except Exception as e:
                self._fail(f"Could not accept event: {e}")

            return 0

    def stop(self) -> None:
        if self._thread is None and self._handle is None:
            return

        with self._callback_lock:
            self._accepting = False

        try:
            if self._handle is not None:
                self._handle.Close()
        except Exception as e:
            self._fail(f"Could not close subscription: {e}")
        finally:
            self._handle = None
            self._stop_event.set()

        if self._bookmark is not None:
            try:
                self._bookmark.Close()
            except Exception as e:
                self._fail(f"Could not close resume bookmark: {e}")
            finally:
                self._bookmark = None

        if self._thread is not None:
            if self._thread.ident is not None:
                self._thread.join()

            self._thread = None
        
        if self._failed.is_set():
            post_log("[Collector] Stopped. See earlier messages")
        else:
            post_log("[Collector] Stopped")
