#!/usr/bin/env python3
"""
mtt_hot_pages_timeline.py — per time-bin hot page table.

For each --bin-ms time bucket (default 10 ms), collect the top-N most-accessed
4 KiB pages and write them to a CSV table.

Output columns
--------------
  ts_bin_ms        : bucket start time, relative to t0 (first event) in milliseconds
  rank             : 1 = hottest in that bucket (ranked by bytes_described)
  page_hex         : page-aligned address in hex (e.g. 0x7ee05c068000)
  touch_count      : number of SGE→page overlaps in this bucket
                     (each SGE that touches a page counts as one "touch")
  bytes_described  : SGE bytes attributed to this page (ibv_sge.length,
                     partial for first/last page of a multi-page SGE).
                     This is *requested/described* DMA size, not confirmed-
                     transferred bytes (which require CQE wc.byte_len).
  lkeys            : comma-separated list of distinct lkeys that referenced this page

Usage examples
--------------
  # Auto-detect live vLLM PIDs:
  python mtt_hot_pages_timeline.py --auto-from-nvidia-smi

  # Read files explicitly:
  python mtt_hot_pages_timeline.py --wr '/tmp/mlx5_wrtrace.*.jsonl'

  # Restrict to a time range (ms from first event):
  python mtt_hot_pages_timeline.py --auto-from-nvidia-smi \\
      --start-ms 500 --end-ms 2000

  # Wider bins, more ranks, custom output:
  python mtt_hot_pages_timeline.py --auto-from-nvidia-smi \\
      --bin-ms 50 --top-n 30 --out /tmp/hot_pages_timeline.csv
"""

from __future__ import annotations

import argparse
import bisect
import csv
import glob
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from typing import Dict, Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
PAGE_SHIFT = 16  # 64 KiB pages (GPU)
_DEFAULT_WR_PATTERN = "/tmp/mlx5_wrtrace.{pid}.jsonl"
_DEFAULT_MR_PATTERN = "/tmp/verbs_*_{pid}.jsonl"
_SCAN_WR_GLOB = "mlx5_wrtrace.*.jsonl"
_SCAN_MR_GLOB = "verbs_*.jsonl"

# MrTable: (pid, lkey) -> sorted list of (iova, length, start_ns, end_ns)
# pid==0 is used as a wildcard when pid is absent from the MR record.
MrTable = Dict[Tuple[int, int], List[Tuple[int, int, int, int]]]


# ---------------------------------------------------------------------------
# Page-walk helper
# ---------------------------------------------------------------------------

def iter_pages(addr: int, length: int, page_shift: int = PAGE_SHIFT):
    """Yield (page_addr, bytes_on_page) for every page an SGE touches.

    A single SGE whose buffer spans multiple pages will produce one tuple per
    page, with ``bytes_on_page`` reflecting only the portion of the SGE that
    falls inside that page (correct for first/last partial pages).
    """
    if addr == 0 or length <= 0:
        return
    page_sz = 1 << page_shift
    end = addr + length  # exclusive
    p = (addr // page_sz) * page_sz
    while p < end:
        p_end = p + page_sz
        lo = addr if addr > p else p
        hi = end if end < p_end else p_end
        yield p, hi - lo
        p = p_end


# ---------------------------------------------------------------------------
# MR event ingestion
# ---------------------------------------------------------------------------

def load_mr_table(paths: List[str]) -> Tuple[MrTable, int]:
    """Parse MR_REG / MR_DEREG events from verbs JSONL files.

    Returns
    -------
    table : MrTable
        {(pid, lkey): [(iova, length, start_ns, end_ns), ...]}  sorted by start_ns.
        When pid is missing from the record, key uses pid=0 (wildcard).
    n_loaded : int
        Number of MR_REG records successfully loaded.
    """
    # raw regs: (pid, lkey) -> [(iova, length, start_ns)]
    regs:   Dict[Tuple[int, int], List[Tuple[int, int, int]]] = defaultdict(list)
    # dereg timestamps: (pid, lkey) -> [ts_ns, ...]
    deregs: Dict[Tuple[int, int], List[int]] = defaultdict(list)
    n_skipped_no_addr  = 0
    n_skipped_zero_len = 0
    # Map WR-trace kind values to the canonical operation names
    _OP_MAP: Dict[str, str] = {
        "reg_mr":        "MR_REG",
        "reg_dmabuf_mr": "MR_REG",
        "dereg_mr":      "MR_DEREG",
    }

    for path in paths:
        try:
            fh = open(path)
        except OSError as e:
            print(f"[warn] Cannot open MR file {path}: {e}", file=sys.stderr)
            continue
        with fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                # Support both verbs-log format (operation field) and
                # WR-trace format (kind field: "reg_mr", "reg_dmabuf_mr", "dereg_mr")
                op = rec.get("operation") or rec.get("kind", "")
                op = _OP_MAP.get(op, op)   # normalise kind → operation name
                if op not in ("MR_REG", "MR_DEREG", "MR_DESTROY"):
                    continue
                pid  = int(rec["pid"]) if rec.get("pid") is not None else 0
                ts   = int(rec.get("timestamp_ns") or rec.get("ts_ns") or 0)
                lkey = rec.get("lkey")
                if lkey is None:
                    continue
                lkey = int(lkey)
                if op == "MR_REG":
                    iova = rec.get("iova") or rec.get("addr")
                    length = rec.get("length")
                    if iova is None:
                        n_skipped_no_addr += 1
                        continue
                    if length is None or int(length) <= 0:
                        n_skipped_zero_len += 1
                        continue
                    regs[(pid, lkey)].append((int(iova), int(length), ts))
                else:
                    deregs[(pid, lkey)].append(ts)

    MAX_NS = (1 << 63) - 1
    table: MrTable = {}
    n_loaded = 0
    for (pid, lkey), reg_list in regs.items():
        reg_list.sort(key=lambda r: r[2])           # sort by start_ns
        dereg_ts = sorted(deregs.get((pid, lkey), []))
        intervals: List[Tuple[int, int, int, int]] = []
        for i, (iova, length, start_ns) in enumerate(reg_list):
            # end = next reg's start, then clipped to first dereg after start
            if i + 1 < len(reg_list):
                end_ns = reg_list[i + 1][2]
            else:
                end_ns = MAX_NS
            if dereg_ts:
                pos = bisect.bisect_right(dereg_ts, start_ns)
                if pos < len(dereg_ts):
                    end_ns = min(end_ns, dereg_ts[pos])
            intervals.append((iova, length, start_ns, end_ns))
        table[(pid, lkey)] = intervals
        n_loaded += len(intervals)

    if n_skipped_no_addr or n_skipped_zero_len:
        print(
            f"[warn] Skipped MR_REG records: {n_skipped_no_addr} missing iova/addr "
            f"(e.g. older REG_DMABUF_MR logs), {n_skipped_zero_len} with length=0",
            file=sys.stderr,
        )
    return table, sum(len(v) for v in regs.values())


def annotate_mr(
    mr_table: MrTable,
    pid: int,
    lkey: int,
    page_addr: int,
    ts_ns: Optional[int] = None,
) -> Tuple[str, str]:
    """Return (mr_iova_hex, mr_status) for a page address against loaded MR data.

    mr_status values
    ----------------
    inside       – page falls within a known MR that was active at ts_ns
                   (or active at any time if ts_ns is None)
    outside_mr   – lkey is known but page is outside every interval's iova range
    no_mr_data   – lkey not present in the MR table at all

    mr_iova_hex  – hex base address of the matched MR (empty string if no match)
    """
    # Try (pid, lkey) then fall back to (0, lkey) for older logs without pid,
    # then finally scan all pids for this lkey (handles cross-file pid mismatch)
    candidates = mr_table.get((pid, lkey)) or mr_table.get((0, lkey))
    if not candidates:
        # Last resort: find any (*, lkey) entry
        for (tpid, tlkey), ivals in mr_table.items():
            if tlkey == lkey:
                candidates = ivals
                break
    if not candidates:
        return ("", "no_mr_data")

    for (iova, length, start_ns, end_ns) in candidates:
        if ts_ns is not None and not (start_ns <= ts_ns < end_ns):
            continue
        if iova <= page_addr < iova + length:
            return (f"0x{iova:016x}", "inside")

    # lkey known but page outside every active interval
    return ("", "outside_mr")


# ---------------------------------------------------------------------------
# File discovery (same logic as mtt_access_pattern.py)
# ---------------------------------------------------------------------------

def _nvidia_smi_pids(nvidia_smi_bin: str) -> List[int]:
    try:
        out = subprocess.check_output(
            [nvidia_smi_bin, "--query-compute-apps=pid",
             "--format=csv,noheader"],
            stderr=subprocess.DEVNULL, text=True,
        )
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        line = line.strip()
        if line.isdigit():
            pids.append(int(line))
    return pids


def _expand_pattern(pat: str, pid: int) -> List[str]:
    return sorted(glob.glob(pat.format(pid=pid)))


def resolve_wr_files(
    wr_globs: List[str],
    auto: bool,
    pids: List[int],
    nvidia_smi_bin: str,
    scan_dir: Optional[str],
) -> List[str]:
    files: List[str] = []
    for g in wr_globs:
        files.extend(sorted(glob.glob(g)))

    if auto or pids:
        all_pids = list(pids)
        if auto:
            all_pids.extend(_nvidia_smi_pids(nvidia_smi_bin))
        all_pids = list(dict.fromkeys(all_pids))
        if all_pids:
            print(f"[info] PIDs: {all_pids}", file=sys.stderr)
        for pid in all_pids:
            files.extend(_expand_pattern(_DEFAULT_WR_PATTERN, pid))

    if not files and scan_dir:
        print(f"[info] No files found yet, scanning {scan_dir} ...", file=sys.stderr)
        files = sorted(glob.glob(os.path.join(scan_dir, _SCAN_WR_GLOB)))

    files = list(dict.fromkeys(files))
    return files


def resolve_mr_files(
    mr_globs: List[str],
    auto: bool,
    pids: List[int],
    scan_dir: Optional[str],
) -> List[str]:
    """Discover verbs JSONL files (MR_REG/MR_DEREG events)."""
    files: List[str] = []
    for g in mr_globs:
        files.extend(sorted(glob.glob(g)))

    if auto or pids:
        for pid in list(dict.fromkeys(pids)):
            files.extend(_expand_pattern(_DEFAULT_MR_PATTERN, pid))

    if not files and scan_dir:
        files = sorted(glob.glob(os.path.join(scan_dir, _SCAN_MR_GLOB)))

    files = list(dict.fromkeys(files))
    return files


# ---------------------------------------------------------------------------
# JSONL streaming
# ---------------------------------------------------------------------------

def iter_sge_events(paths: List[str]) -> Iterator[dict]:
    for path in paths:
        try:
            fh = open(path)
        except OSError as e:
            print(f"[warn] Cannot open {path}: {e}", file=sys.stderr)
            continue
        with fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("kind") in ("send", "recv"):
                    yield ev


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------

def _add_mr_annotation(
    rows: List[dict],
    mr_table: MrTable,
    pid: int = 0,
) -> None:
    """Annotate rows in-place with 'mr_iova' and 'mr_status' columns.

    Works for all three output modes.  When the row already carries a 'pid'
    field that is used instead of the ``pid`` default.
    """
    for row in rows:
        row_pid = row.get("pid", pid)
        page_addr = int(row["page_hex"], 16)
        # A page may have been touched by multiple lkeys; report best match
        raw_lkeys = row.get("lkeys", "")
        lkey_list = [int(lk, 16) for lk in raw_lkeys.split(",") if lk.strip()]
        best_iova = ""
        best_status = "no_mr_data"
        for lk in lkey_list:
            iova_hex, status = annotate_mr(mr_table, row_pid, lk, page_addr)
            if status == "inside":
                best_iova, best_status = iova_hex, status
                break
            if status == "outside_mr" and best_status == "no_mr_data":
                best_status = "outside_mr"
        row["mr_iova"]   = best_iova
        row["mr_status"] = best_status


def build_hot_page_timeline(
    paths: List[str],
    bin_ns: int,
    top_n: int,
    start_ns_rel: Optional[int],  # relative to t0
    end_ns_rel: Optional[int],    # relative to t0
    mr_table: Optional[MrTable] = None,
) -> List[dict]:
    """
    Returns a list of row dicts, sorted by (ts_bin_ms, rank).

    Uses two streaming passes so that raw events are never held in RAM:
      Pass 1 – find t0 (global minimum ts_ns across all files).
      Pass 2 – stream again, expand each SGE into all 4 KiB pages it touches,
               and accumulate directly into the time-bin buckets.

    Column semantics
    ----------------
    touch_count     : number of SGE→page overlaps (each SGE that touches a page
                      counts as one "touch" for that page)
    bytes_described : SGE bytes attributed to this page (= sge.length for a
                      single-page SGE; partial bytes for the first/last page of
                      a multi-page SGE).  This is *requested* DMA size, not
                      confirmed-transferred bytes (which would require CQE data).
    """
    # ------------------------------------------------------------------
    # Pass 1: find t0 by streaming (no list accumulation)
    # ------------------------------------------------------------------
    print("[info] Pass 1: finding t0 ...", file=sys.stderr)
    t0: Optional[int] = None
    t_last: Optional[int] = None
    total_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if t0 is None or ts < t0:
            t0 = ts
        if t_last is None or ts > t_last:
            t_last = ts
        total_events += 1

    if t0 is None:
        print("[error] No send/recv events found.", file=sys.stderr)
        return []

    span_ms = (t_last - t0) / 1_000_000  # type: ignore[operator]
    print(f"[info] {total_events:,} SGE events; t0 = {t0}  span = {span_ms:,.1f} ms  "
          f"(use --start-ms 0 --end-ms {span_ms:.0f} for full range)",
          file=sys.stderr)

    lo_abs: int = (t0 + start_ns_rel) if start_ns_rel is not None else 0
    hi_abs: float = (t0 + end_ns_rel) if end_ns_rel is not None else float("inf")

    # ------------------------------------------------------------------
    # Pass 2: streaming aggregation into bins
    # bins: bin_index -> {page_addr -> {"count": int, "bytes": int, "lkeys": set}}
    # ------------------------------------------------------------------
    print("[info] Pass 2: aggregating into bins ...", file=sys.stderr)
    bins: Dict[int, Dict[int, dict]] = defaultdict(
        lambda: defaultdict(lambda: {"count": 0, "bytes": 0, "lkeys": set()})
    )
    filtered_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if ts < lo_abs or ts >= hi_abs:
            continue
        addr   = ev.get("addr", 0)
        length = ev.get("len", 0)
        lkey   = ev.get("lkey", 0)
        if addr == 0 or length <= 0:
            continue
        filtered_events += 1
        idx = (ts - t0) // bin_ns
        for page, page_bytes in iter_pages(addr, length):
            entry = bins[idx][page]
            entry["count"] += 1
            entry["bytes"] += page_bytes
            entry["lkeys"].add(lkey)

    if not bins:
        print("[error] No events in the requested time window.", file=sys.stderr)
        return []

    if start_ns_rel is not None or end_ns_rel is not None:
        print(f"[info] After time filter: {filtered_events:,} events", file=sys.stderr)

    # ------------------------------------------------------------------
    # Build sorted output rows; rank by bytes_described (more meaningful
    # than raw touch count for identifying DMA-heavy pages)
    # ------------------------------------------------------------------
    rows: List[dict] = []
    for bin_idx in sorted(bins.keys()):
        bin_ms = bin_idx * bin_ns / 1_000_000
        page_data = bins[bin_idx]
        top = sorted(page_data.items(), key=lambda kv: -kv[1]["bytes"])[:top_n]
        for rank, (page, d) in enumerate(top, 1):
            lkeys_str = ",".join(f"0x{lk:x}" for lk in sorted(d["lkeys"]))
            rows.append({
                "ts_bin_ms":       f"{bin_ms:.1f}",
                "rank":            rank,
                "page_hex":        f"0x{page:016x}",
                "touch_count":     d["count"],
                "bytes_described": d["bytes"],
                "lkeys":           lkeys_str,
            })

    if mr_table:
        _add_mr_annotation(rows, mr_table)
    return rows


def build_page_totals_by_pid(
    paths: List[str],
    start_ns_rel: Optional[int],
    end_ns_rel: Optional[int],
    mr_table: Optional[MrTable] = None,
) -> List[dict]:
    """
    Aggregate events per (pid, page).  Returns a tidy table sorted by
    (pid, bytes_described desc) — one row per GPU × page.

    Uses two streaming passes: Pass 1 finds t0; Pass 2 aggregates without
    holding raw events in RAM.

    Column semantics: see build_hot_page_timeline docstring.
    """
    # ------------------------------------------------------------------
    # Pass 1: find t0
    # ------------------------------------------------------------------
    print("[info] Pass 1: finding t0 ...", file=sys.stderr)
    t0: Optional[int] = None
    t_last: Optional[int] = None
    total_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if t0 is None or ts < t0:
            t0 = ts
        if t_last is None or ts > t_last:
            t_last = ts
        total_events += 1

    if t0 is None:
        print("[error] No send/recv events found.", file=sys.stderr)
        return []

    span_ms = (t_last - t0) / 1_000_000  # type: ignore[operator]
    print(f"[info] {total_events:,} SGE events; t0 = {t0}  span = {span_ms:,.1f} ms  "
          f"(use --start-ms 0 --end-ms {span_ms:.0f} for full range)",
          file=sys.stderr)

    lo_abs: int = (t0 + start_ns_rel) if start_ns_rel is not None else 0
    hi_abs: float = (t0 + end_ns_rel) if end_ns_rel is not None else float("inf")

    # ------------------------------------------------------------------
    # Pass 2: streaming aggregation per (pid, page)
    # ------------------------------------------------------------------
    print("[info] Pass 2: aggregating per (pid, page) ...", file=sys.stderr)
    totals: Dict[Tuple[int, int], dict] = defaultdict(
        lambda: {"count": 0, "bytes": 0, "lkeys": set()}
    )
    filtered_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if ts < lo_abs or ts >= hi_abs:
            continue
        addr   = ev.get("addr", 0)
        length = ev.get("len", 0)
        lkey   = ev.get("lkey", 0)
        pid    = ev.get("pid", 0)
        if addr == 0 or length <= 0:
            continue
        filtered_events += 1
        for page, page_bytes in iter_pages(addr, length):
            entry = totals[(pid, page)]
            entry["count"] += 1
            entry["bytes"] += page_bytes
            entry["lkeys"].add(lkey)

    if not totals:
        print("[error] No events in the requested time window.", file=sys.stderr)
        return []

    if start_ns_rel is not None or end_ns_rel is not None:
        print(f"[info] After time filter: {filtered_events:,} events", file=sys.stderr)

    all_pids = sorted({pid for pid, _ in totals})
    print(f"[info] PIDs (GPUs): {all_pids}", file=sys.stderr)

    rows: List[dict] = []
    for pid in all_pids:
        pid_rows = [(page, d) for (p, page), d in totals.items() if p == pid]
        for page, d in sorted(pid_rows, key=lambda kv: -kv[1]["bytes"]):
            lkeys_str = ",".join(f"0x{lk:x}" for lk in sorted(d["lkeys"]))
            rows.append({
                "pid":             pid,
                "page_hex":        f"0x{page:016x}",
                "touch_count":     d["count"],
                "bytes_described": d["bytes"],
                "lkeys":           lkeys_str,
            })

    if mr_table:
        _add_mr_annotation(rows, mr_table)
    return rows


def build_page_totals(
    paths: List[str],
    start_ns_rel: Optional[int],
    end_ns_rel: Optional[int],
    mr_table: Optional[MrTable] = None,
) -> List[dict]:
    """
    Aggregate all events into a flat table: one row per page, sorted by
    bytes_described descending.  No time binning.

    Uses two streaming passes: Pass 1 finds t0; Pass 2 aggregates without
    holding raw events in RAM.

    Column semantics: see build_hot_page_timeline docstring.
    """
    # ------------------------------------------------------------------
    # Pass 1: find t0
    # ------------------------------------------------------------------
    print("[info] Pass 1: finding t0 ...", file=sys.stderr)
    t0: Optional[int] = None
    t_last: Optional[int] = None
    total_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if t0 is None or ts < t0:
            t0 = ts
        if t_last is None or ts > t_last:
            t_last = ts
        total_events += 1

    if t0 is None:
        print("[error] No send/recv events found.", file=sys.stderr)
        return []

    span_ms = (t_last - t0) / 1_000_000  # type: ignore[operator]
    print(f"[info] {total_events:,} SGE events; t0 = {t0}  span = {span_ms:,.1f} ms  "
          f"(use --start-ms 0 --end-ms {span_ms:.0f} for full range)",
          file=sys.stderr)

    lo_abs: int = (t0 + start_ns_rel) if start_ns_rel is not None else 0
    hi_abs: float = (t0 + end_ns_rel) if end_ns_rel is not None else float("inf")

    # ------------------------------------------------------------------
    # Pass 2: streaming aggregation per page
    # ------------------------------------------------------------------
    print("[info] Pass 2: aggregating per page ...", file=sys.stderr)
    totals: Dict[int, dict] = defaultdict(lambda: {"count": 0, "bytes": 0, "lkeys": set()})
    filtered_events = 0
    for ev in iter_sge_events(paths):
        ts = ev.get("ts_ns", 0)
        if ts < lo_abs or ts >= hi_abs:
            continue
        addr   = ev.get("addr", 0)
        length = ev.get("len", 0)
        lkey   = ev.get("lkey", 0)
        if addr == 0 or length <= 0:
            continue
        filtered_events += 1
        for page, page_bytes in iter_pages(addr, length):
            entry = totals[page]
            entry["count"] += 1
            entry["bytes"] += page_bytes
            entry["lkeys"].add(lkey)

    if not totals:
        print("[error] No events in the requested time window.", file=sys.stderr)
        return []

    if start_ns_rel is not None or end_ns_rel is not None:
        print(f"[info] After time filter: {filtered_events:,} events", file=sys.stderr)

    rows: List[dict] = []
    for page, d in sorted(totals.items(), key=lambda kv: -kv[1]["bytes"]):
        lkeys_str = ",".join(f"0x{lk:x}" for lk in sorted(d["lkeys"]))
        rows.append({
            "page_hex":        f"0x{page:016x}",
            "touch_count":     d["count"],
            "bytes_described": d["bytes"],
            "lkeys":           lkeys_str,
        })

    if mr_table:
        _add_mr_annotation(rows, mr_table)
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # File discovery
    disc = p.add_argument_group("File discovery")
    disc.add_argument("--wr", metavar="GLOB", action="append", default=[],
                      help="WR-trace JSONL glob(s) (mlx5_wrtrace.*.jsonl)")
    disc.add_argument("--auto-from-nvidia-smi", action="store_true",
                      help="Auto-detect live GPU PIDs via nvidia-smi")
    disc.add_argument("--pid", type=int, action="append", default=[],
                      dest="pids", metavar="PID",
                      help="Explicit PID(s) to match files for")
    disc.add_argument("--nvidia-smi", default="nvidia-smi",
                      metavar="BIN", help="Path to nvidia-smi binary")
    disc.add_argument("--scan-dir", default="/tmp", metavar="DIR",
                      help="Fall-back directory to glob for wrtrace files (default: /tmp)")
    disc.add_argument("--mr", metavar="GLOB", action="append", default=[],
                      help="Verbs JSONL glob(s) containing MR_REG/MR_DEREG events "
                           "(verbs_*_<pid>.jsonl).  When provided, each output row "
                           "gains mr_iova and mr_status columns.")
    disc.add_argument("--auto-mr", action="store_true",
                      help="Auto-resolve MR files by the same PIDs used for WR files")

    # Time window / bucket settings
    tw = p.add_argument_group("Time window")
    tw.add_argument("--bin-ms", type=float, default=10.0,
                    help="Bucket width in milliseconds (default: 10)")
    tw.add_argument("--start-ms", type=float, default=None,
                    help="Start offset in ms from first event (default: beginning)")
    tw.add_argument("--end-ms", type=float, default=None,
                    help="End offset in ms from first event (default: end)")
    tw.add_argument("--top-n", type=int, default=20,
                    help="Number of hottest pages to keep per bucket (default: 20)")
    tw.add_argument("--aggregate", action="store_true",
                    help="Output one row per page (total counts), no time binning")
    tw.add_argument("--by-pid", action="store_true",
                    help="Output one row per GPU(pid) × page, for per-GPU histogram")

    # Output
    p.add_argument("--out", default="-", metavar="FILE",
                   help="Output CSV file path (default: stdout)")
    return p


def main() -> int:
    args = build_parser().parse_args()

    wr_files = resolve_wr_files(
        wr_globs=args.wr,
        auto=args.auto_from_nvidia_smi,
        pids=args.pids,
        nvidia_smi_bin=args.nvidia_smi,
        scan_dir=args.scan_dir,
    )
    if not wr_files:
        print(
            "[error] No WR-trace files found.\n"
            "  Set MLX5_WRTRACE=1 and MLX5_WRTRACE_OUT=/tmp/mlx5_wrtrace.%d.jsonl,\n"
            "  then re-run your workload and pass --auto-from-nvidia-smi or --wr <glob>.",
            file=sys.stderr,
        )
        return 1

    print(f"[info] WR-trace files ({len(wr_files)}):", file=sys.stderr)
    for f in wr_files:
        print(f"  {f}", file=sys.stderr)

    # Optional MR table for page-range validation
    mr_table: Optional[MrTable] = None
    if args.mr or args.auto_mr:
        # Reuse the same PIDs already discovered for WR files
        mr_files = resolve_mr_files(
            mr_globs=args.mr,
            auto=args.auto_mr,
            pids=args.pids,
            scan_dir=args.scan_dir,
        )
        if mr_files:
            print(f"[info] MR event files ({len(mr_files)}):", file=sys.stderr)
            for f in mr_files:
                print(f"  {f}", file=sys.stderr)
            mr_table, n_reg = load_mr_table(mr_files)
            print(f"[info] Loaded {n_reg} MR_REG intervals across "
                  f"{len(mr_table)} (pid, lkey) pairs", file=sys.stderr)
        else:
            print("[warn] --mr/--auto-mr specified but no MR event files found; "
                  "skipping MR annotation", file=sys.stderr)

    has_mr = mr_table is not None
    mr_extra = ["mr_iova", "mr_status"] if has_mr else []

    start_ns  = int(args.start_ms * 1_000_000) if args.start_ms is not None else None
    end_ns    = int(args.end_ms   * 1_000_000) if args.end_ms   is not None else None

    if args.by_pid:
        rows = build_page_totals_by_pid(
            paths=wr_files,
            start_ns_rel=start_ns,
            end_ns_rel=end_ns,
            mr_table=mr_table,
        )
        fieldnames = ["pid", "page_hex", "touch_count", "bytes_described", "lkeys"] + mr_extra
    elif args.aggregate:
        rows = build_page_totals(
            paths=wr_files,
            start_ns_rel=start_ns,
            end_ns_rel=end_ns,
            mr_table=mr_table,
        )
        fieldnames = ["page_hex", "touch_count", "bytes_described", "lkeys"] + mr_extra
    else:
        bin_ns = int(args.bin_ms * 1_000_000)
        rows = build_hot_page_timeline(
            paths=wr_files,
            bin_ns=bin_ns,
            top_n=args.top_n,
            start_ns_rel=start_ns,
            end_ns_rel=end_ns,
            mr_table=mr_table,
        )
        fieldnames = ["ts_bin_ms", "rank", "page_hex", "touch_count", "bytes_described", "lkeys"] + mr_extra

    if not rows:
        return 1

    if args.out == "-":
        writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    else:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        print(f"[info] Wrote {len(rows):,} rows → {args.out}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
