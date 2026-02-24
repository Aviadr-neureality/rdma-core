# RDMA DMA-Page Access Measurement Methodology

## Overview

This document describes the end-to-end measurement pipeline used to identify
which memory pages are most heavily accessed by the RDMA NIC over time.  The
goal is to understand the DMA access pattern of applications like vLLM running
on top of an mlx5 RDMA device (e.g. ConnectX-7), including which GPU or CPU
memory regions are passed to the NIC most frequently and when.

---

## 1. What We Are Logging

The instrumentation is a **two-layer trace**:

### 1a. Work-Request (SGE) trace — `mlx5_wrtrace`

Inserted into the mlx5 libibverbs user-space provider
(`rdma-core/providers/mlx5/mlx5_wrtrace.c`).  Activated by setting
`MLX5_WRTRACE=1` at run time; no recompilation of the application is needed.

Every call to `ibv_post_send` or `ibv_post_recv` emits **one JSON line per
SGE** on `CLOCK_MONOTONIC`.  The output file is set via `MLX5_WRTRACE_OUT`
(default: stderr); the path may contain `%d` which is substituted with the
process PID, producing one file per process, e.g.:

```
MLX5_WRTRACE=1 MLX5_WRTRACE_OUT=/tmp/mlx5_wrtrace.%d.jsonl <app>
```

Each SGE record contains:

| Field | Type | Meaning |
|-------|------|---------|
| `kind` | string | `"send"` or `"recv"` |
| `ts_ns` | uint64 | `CLOCK_MONOTONIC` timestamp in nanoseconds at the moment `ibv_post_send/recv` was called |
| `pid` / `tid` | int | Process / kernel thread IDs |
| `qp` | hex string | Pointer to `struct ibv_qp` |
| `qp_num` | uint32 | Hardware QP number |
| `qp_type` | int | `IBV_QPT_RC=2`, `IBV_QPT_UC=3`, `IBV_QPT_UD=4`, … |
| `opcode` | int | Send opcode: `IBV_WR_SEND=0`, `IBV_WR_RDMA_WRITE=1`, `IBV_WR_RDMA_READ=2`, … (absent for recv) |
| `send_flags` | uint | Bitmask: `IBV_SEND_FENCE=1`, `IBV_SEND_SIGNALED=2`, `IBV_SEND_SOLICITED=4`, `IBV_SEND_INLINE=8` (absent for recv) |
| `wr_id` | uint64 | User-supplied WR identifier, echoed in the CQE |
| `num_sge` | int | Total number of SGEs in this WR |
| `sge_idx` | int | Index of this record within the scatter/gather list; `-1` means the WR had zero SGEs |
| `addr` | uint64 | Virtual address of this SGE's buffer (`0` if `num_sge==0`) |
| `len` | uint32 | **Byte length** of this SGE buffer — see §2 |
| `lkey` | uint32 | Local memory region key; links this SGE to the MR registration event |
| `stack` | array | *(optional)* Call-stack frames when `MLX5_WRTRACE_STACK=1` |

### 1b. Memory-Region (MR) lifecycle trace — `verbs` log

A second instrumentation layer in the same provider logs every MR
registration and deregistration:

| Event kind | Key extra fields | Meaning |
|------------|-----------------|---------|
| `reg_mr` | `addr`, `length`, `lkey`, `rkey`, `access` | Host-memory MR; `addr` is the virtual base address |
| `reg_dmabuf_mr` | `iova`, `offset`, `length`, `lkey`, `dmabuf_fd`, `access` | GPU / DMA-buf MR; `iova` is the HCA's I/O virtual address  |
| `dereg_mr` | `lkey`, `rkey`, `addr`, `length` | Marks the end of a MR's lifetime |

Output file pattern: `/tmp/verbs_<pid>_<pid>.jsonl` (configured separately).

---

## 2. SGE `len` — What It Measures and What It Does Not

`sge.length` (logged as `len`) is the **number of bytes described** in this
Scatter/Gather Entry.  It is the value the application wrote into
`ibv_sge.length` before calling `ibv_post_send/recv`.

### What it represents

- For a **send** or **RDMA write**, `len` bytes starting at `addr` will be
  gathered from local memory and placed on the wire.
- For a **recv**, `len` bytes of buffer space are offered to the NIC to
  scatter incoming data into.

### Important caveats

| Caveat | Detail |
|--------|--------|
| **Described, not transferred** | `len` is what was *requested*.  The actual bytes transferred appear in the CQE `wc.byte_len` field, which is only available after the operation completes.  We do **not** currently capture CQEs, so all byte counts in our analysis are *described* DMA sizes. |
| **Inline data** | When `IBV_SEND_INLINE` is set in `send_flags`, the data is copied directly into the WQE and the HCA never performs a DMA from `addr`.  The `len` is still logged (it reflects the inline size), but no page-mapping lookup is meaningful. |
| **Zero-SGE WRs** | A WR with `num_sge=0` emits one record with `sge_idx=-1`, `addr=0`, and `len=0`.  These are filtered out in analysis. |

---

## 3. Translating an SGE Address to Pages

An SGE describes a contiguous byte range `[addr, addr + len)` in virtual
address space.  The NIC's Memory Translation Table (MTT) maps this range at
the granularity of **pages**.

### Page size

We use **64 KiB pages** (`PAGE_SHIFT = 16`), which matches the GPU page size
used by CUDA and the dmabuf MR mapping granularity of ConnectX devices with
large-page iommu mappings.  (Standard CPU host memory uses 4 KiB pages, but
the GPU/DMA-buf path always uses 64 KiB.)

### Page-walk algorithm

```python
PAGE_SHIFT = 16          # 64 KiB
page_sz    = 1 << PAGE_SHIFT   # = 65536

end = addr + length
p   = (addr // page_sz) * page_sz   # align down to page boundary

while p < end:
    p_end       = p + page_sz
    lo          = max(addr, p)
    hi          = min(end,  p_end)
    bytes_on_page = hi - lo          # partial for first/last page
    yield (p, bytes_on_page)
    p = p_end
```

Each yielded `(page_addr, bytes_on_page)` tuple represents:
- `page_addr` — the **page-aligned** base address (key used in the heatmap)
- `bytes_on_page` — the bytes of *this* SGE that land on this page (equal to
  `page_sz` for fully-interior pages; less for the first and last pages of
  a multi-page SGE)

We accumulate `bytes_on_page` into `bytes_described` and increment
`touch_count` by 1 per (SGE, page) pair regardless of the byte count.

### Time-binning

Events are grouped into bins of width `--bin-ms` (default 10 ms).  The bin
index is:

```
bin_idx = (ts_ns - t0) // bin_ns
```

where `t0` is the minimum `ts_ns` across all files in the trace.

---

## 4. MR IOVA → Virtual Address Mapping

When the NIC performs a DMA it uses **IOVA** (I/O Virtual Address), which is
the address in the NIC's virtual address space.  For host MRs the IOVA is
usually equal to the process virtual address; for GPU / dmabuf MRs the IOVA
is explicitly assigned and may differ.

### How we build the MR table

From the `reg_mr` / `reg_dmabuf_mr` / `dereg_mr` log events we build:

```
MrTable: (pid, lkey) → [(iova, length, start_ns, end_ns), ...]
```

- `iova` — for `reg_mr`: the virtual base address (`addr` field); for
  `reg_dmabuf_mr`: the explicit `iova` field.
- `length` — size of the MR in bytes.
- `start_ns` / `end_ns` — lifetime of this MR, derived from
  `reg_mr.ts_ns` and the next `dereg_mr.ts_ns` for the same lkey.

When `pid` is absent from the record (older log format), `pid=0` is used as
a wildcard.

### Annotating a page

Given a page from the SGE analysis, we know its `lkey` and `page_addr` (and
optionally `ts_ns`).  The lookup:

1. Find the candidate intervals for `(pid, lkey)`.
2. For each interval, check:
   - The timestamp falls within `[start_ns, end_ns)` (if timestamps are available).
   - `iova ≤ page_addr < iova + length`.
3. Return the first matching `iova` as `mr_iova`, and status `inside`.

If the lkey is known but the page is outside every interval, status is
`outside_mr`.  If the lkey is not in the table at all, status is `no_mr_data`.

### Output columns: `mr_iova` and `mr_status`

| `mr_status` | Meaning |
|-------------|---------|
| `inside` | Page falls within a known, active MR at the time of the SGE |
| `outside_mr` | lkey is recognized but page address is outside every registered range |
| `no_mr_data` | lkey not present in the MR table; MR log was not captured or this MR was registered before tracing started |

`mr_iova` holds the hex base address of the matched MR, or empty string when
status is not `inside`.

---

## 5. Output CSV Schema

Both `mtt_hot_pages_timeline.py` (time-binned view) and related scripts
produce the following columns:

| Column | Type | Description |
|--------|------|-------------|
| `ts_bin_ms` | float | Bin start time relative to `t0`, in milliseconds |
| `rank` | int | 1 = hottest page in the bin (sorted by `bytes_described` descending) |
| `page_hex` | hex string | 64 KiB page-aligned address, e.g. `0x000071a5afcb0000` |
| `touch_count` | int | Number of (SGE → page) overlaps in this bin |
| `bytes_described` | int | Total SGE bytes attributed to this page in this bin |
| `lkeys` | comma hex | Distinct lkeys that referenced this page in this bin |
| `mr_iova` | hex string | Base IOVA of the matched MR (`""` if no match) |
| `mr_status` | string | `inside` / `outside_mr` / `no_mr_data` |

---

## 6. Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `MLX5_WRTRACE` | *(off)* | Set to `1` to enable SGE logging |
| `MLX5_WRTRACE_OUT` | stderr | Output file; `%d` is replaced with PID |
| `MLX5_WRTRACE_STACK` | *(off)* | Set to `1` to capture call stacks |
| `MLX5_WRTRACE_STACK_DEPTH` | `8` | Number of stack frames to capture |
| `MLX5_WRTRACE_STACK_SKIP` | `3` | Innermost frames to skip (provider internals) |

---

## 7. Data Flow Summary

```
ibv_post_send / ibv_post_recv
        │
        ▼
mlx5_wrtrace (userspace provider hook)
        │  one JSON line per SGE
        ▼
/tmp/mlx5_wrtrace.<pid>.jsonl         /tmp/verbs_<pid>_<pid>.jsonl
     (WR / SGE events)                   (MR reg/dereg events)
        │                                        │
        └──────────────┬─────────────────────────┘
                       ▼
          mtt_hot_pages_timeline.py
                       │
          Pass 1: find t0 (global min ts_ns)
          Pass 2: for each SGE event
                    page-walk [addr, addr+len)
                    → accumulate per (bin, page)
                  rank top-N pages per bin
                  annotate with MR iova / status
                       │
                       ▼
              hot_pages_timeline.csv
```

---

## 8. Limitations and Known Issues

- **Described vs. transferred bytes**: `bytes_described` reflects what the
  application asked to send/receive, not the bytes confirmed by the NIC.
  Real byte counts require CQE `wc.byte_len` capture (not yet implemented).
- **Inline sends**: SGEs with `IBV_SEND_INLINE` do not cause actual DMA from
  memory; they inflate byte counts for affected pages.
- **Page size assumption**: The analysis assumes 64 KiB GPU pages.  CPU-only
  host MRs use 4 KiB pages; to analyse those, set `PAGE_SHIFT = 12` in the
  script.
- **MR log gaps**: If MR registration happened before tracing started, or in a
  different process, `mr_status` will be `no_mr_data`.  Ensure the verbs log
  and the WR trace cover the same time window and processes.
- **Timestamp base**: All times are relative to the first SGE event (`t0`),
  which may differ slightly from wall clock or process start time.
