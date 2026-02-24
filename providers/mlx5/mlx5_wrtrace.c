/*
 * Copyright (c) 2012 Mellanox Technologies, Inc.  All rights reserved.
 *
 * This software is available to you under a choice of one of two
 * licenses.  You may choose to be licensed under the terms of the GNU
 * General Public License (GPL) Version 2, available from the file
 * COPYING in the main directory of this source tree, or the
 * OpenIB.org BSD license below:
 *
 *     Redistribution and use in source and binary forms, with or
 *     without modification, are permitted provided that the following
 *     conditions are met:
 *
 *      - Redistributions of source code must retain the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer.
 *
 *      - Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials
 *        provided with the distribution.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * mlx5_wrtrace.c — Work-Request Trace logging module for the mlx5 provider.
 *
 * See mlx5_wrtrace.h for the public API and environment-variable knobs.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <sys/syscall.h>

#include "mlx5_wrtrace.h"

/* -------------------------------------------------------------------------
 * Module-private state
 * ---------------------------------------------------------------------- */

static pthread_once_t  mlx5_wrtrace_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t mlx5_wrtrace_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE           *mlx5_wrtrace_fp;
static int             mlx5_wrtrace_stack_enabled;
static int             mlx5_wrtrace_stack_depth = 8;
static int             mlx5_wrtrace_stack_skip  = 3;

/* Public: checked by hot-path callers before doing anything else */
int mlx5_wrtrace_enabled;

#define MLX5_WRTRACE_MAX_STACK_FRAMES 32
#define MLX5_WRTRACE_STR_ESC_SIZE     1024

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

static inline long mlx5_wrtrace_gettid(void)
{
	return syscall(SYS_gettid);
}

static inline unsigned long long mlx5_wrtrace_ts_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((unsigned long long)ts.tv_sec * 1000000000ull) +
	       (unsigned long long)ts.tv_nsec;
}

static int mlx5_wrtrace_parse_int_env(const char *name, int default_value,
				      int min_value, int max_value)
{
	const char *value = getenv(name);
	char *end = NULL;
	long parsed;

	if (!value || !value[0])
		return default_value;

	errno = 0;
	parsed = strtol(value, &end, 10);
	if (errno || end == value || (end && *end))
		return default_value;

	if (parsed < min_value)
		parsed = min_value;
	if (parsed > max_value)
		parsed = max_value;
	return (int)parsed;
}

/*
 * Escape special JSON characters in *src* into *dst*.
 * Handles \", \\, \n, \r, \t and drops control characters < 0x20.
 */
static void mlx5_wrtrace_json_escape(const char *src, char *dst, size_t dst_sz)
{
	size_t i = 0;
	size_t o = 0;

	if (!dst_sz)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}

	while (src[i] && o + 1 < dst_sz) {
		unsigned char c = src[i++];

		switch (c) {
		case '\"':
		case '\\':
			if (o + 2 >= dst_sz)
				goto out;
			dst[o++] = '\\';
			dst[o++] = (char)c;
			break;
		case '\n':
			if (o + 2 >= dst_sz)
				goto out;
			dst[o++] = '\\';
			dst[o++] = 'n';
			break;
		case '\r':
			if (o + 2 >= dst_sz)
				goto out;
			dst[o++] = '\\';
			dst[o++] = 'r';
			break;
		case '\t':
			if (o + 2 >= dst_sz)
				goto out;
			dst[o++] = '\\';
			dst[o++] = 't';
			break;
		default:
			if (c < 0x20)
				break;
			dst[o++] = (char)c;
			break;
		}
	}

out:
	dst[o] = '\0';
}

/*
 * Format a single stack frame into *dst* in addr2line-compatible form:
 *   lib(sym+0xoffset) [0xip]
 *
 * Prefers dladdr symbols when available and falls back to module-relative
 * offsets or raw IPs.
 */
static void mlx5_wrtrace_format_frame(void *frame, char *dst, size_t dst_sz)
{
	Dl_info info;
	uintptr_t ip = (uintptr_t)frame;

	if (!dst_sz)
		return;

	if (dladdr(frame, &info) && info.dli_fname && info.dli_fname[0]) {
		if (info.dli_sname && info.dli_sname[0] && info.dli_saddr) {
			snprintf(dst, dst_sz, "%s(%s+0x%llx) [0x%llx]",
				 info.dli_fname, info.dli_sname,
				 (unsigned long long)(ip -
					(uintptr_t)info.dli_saddr),
				 (unsigned long long)ip);
		} else if (info.dli_fbase) {
			snprintf(dst, dst_sz, "%s(+0x%llx) [0x%llx]",
				 info.dli_fname,
				 (unsigned long long)(ip -
					(uintptr_t)info.dli_fbase),
				 (unsigned long long)ip);
		} else {
			snprintf(dst, dst_sz, "%s(?""?) [0x%llx]",
				 info.dli_fname, (unsigned long long)ip);
		}
		return;
	}

	snprintf(dst, dst_sz, "0x%llx", (unsigned long long)ip);
}

/* -------------------------------------------------------------------------
 * Initialisation (called once via pthread_once)
 * ---------------------------------------------------------------------- */

static void mlx5_wrtrace_init(void)
{
	const char *enabled      = getenv("MLX5_WRTRACE");
	const char *stack_enabled = getenv("MLX5_WRTRACE_STACK");
	const char *path;
	const char *pid_fmt;
	char pid_path[512];

	if (!enabled || enabled[0] != '1') {
		mlx5_wrtrace_enabled = 0;
		return;
	}

	mlx5_wrtrace_enabled       = 1;
	mlx5_wrtrace_stack_enabled = 0;

	if (stack_enabled && stack_enabled[0] == '1') {
		mlx5_wrtrace_stack_enabled = 1;
		mlx5_wrtrace_stack_depth =
			mlx5_wrtrace_parse_int_env("MLX5_WRTRACE_STACK_DEPTH",
						   8, 1,
						   MLX5_WRTRACE_MAX_STACK_FRAMES);
		mlx5_wrtrace_stack_skip =
			mlx5_wrtrace_parse_int_env("MLX5_WRTRACE_STACK_SKIP",
						   3, 0,
						   MLX5_WRTRACE_MAX_STACK_FRAMES - 1);
	}

	path = getenv("MLX5_WRTRACE_OUT");
	if (path && path[0]) {
		pid_fmt = strstr(path, "%d");
		if (pid_fmt) {
			size_t prefix_len = pid_fmt - path;
			int ret;

			ret = snprintf(pid_path, sizeof(pid_path),
				       "%.*s%d%s",
				       (int)prefix_len, path,
				       (int)getpid(), pid_fmt + 2);
			if (ret > 0 && (size_t)ret < sizeof(pid_path))
				mlx5_wrtrace_fp = fopen(pid_path, "a");
		} else {
			mlx5_wrtrace_fp = fopen(path, "a");
		}
	}

	if (!mlx5_wrtrace_fp)
		mlx5_wrtrace_fp = stderr;

	setvbuf(mlx5_wrtrace_fp, NULL, _IOLBF, 0);
}

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

void mlx5_wrtrace_ensure_init(void)
{
	pthread_once(&mlx5_wrtrace_once, mlx5_wrtrace_init);
}

/*
 * Build the optional stack JSON fragment into *stack_json*.
 * Produces an empty string when stack capture is disabled.
 *
 * Output format (when enabled):
 *   ,\"stack\":[\"lib(sym+0xoff) [0xip]\",...]
 *   ,\"stack_truncated\":1   (appended if the buffer was too small)
 */
void mlx5_wrtrace_build_stack_json(char *stack_json, size_t stack_json_sz)
{
	void *frames[MLX5_WRTRACE_MAX_STACK_FRAMES];
	int requested;
	int depth;
	int start;
	int i;
	size_t pos = 0;
	int truncated = 0;

	if (!stack_json_sz)
		return;

	stack_json[0] = '\0';
	if (!mlx5_wrtrace_stack_enabled)
		return;

	requested = mlx5_wrtrace_stack_depth + mlx5_wrtrace_stack_skip;
	if (requested > MLX5_WRTRACE_MAX_STACK_FRAMES)
		requested = MLX5_WRTRACE_MAX_STACK_FRAMES;

	depth = backtrace(frames, requested);
	start = mlx5_wrtrace_stack_skip;
	if (depth <= start) {
		snprintf(stack_json, stack_json_sz, ",\"stack\":[]");
		return;
	}

	pos += snprintf(stack_json + pos, stack_json_sz - pos, ",\"stack\":[");
	for (i = start; i < depth && pos + 8 < stack_json_sz; ++i) {
		char frame_buf[MLX5_WRTRACE_STR_ESC_SIZE];
		char escaped[MLX5_WRTRACE_STR_ESC_SIZE];

		mlx5_wrtrace_format_frame(frames[i], frame_buf, sizeof(frame_buf));
		mlx5_wrtrace_json_escape(frame_buf, escaped, sizeof(escaped));
		pos += snprintf(stack_json + pos, stack_json_sz - pos,
				"%s\"%s\"", i == start ? "" : ",", escaped);
		if (pos >= stack_json_sz - 8)
			truncated = 1;
	}

	if (pos + 2 < stack_json_sz) {
		pos += snprintf(stack_json + pos, stack_json_sz - pos, "]");
		if (truncated)
			pos += snprintf(stack_json + pos, stack_json_sz - pos,
					",\"stack_truncated\":1");
	} else {
		snprintf(stack_json, stack_json_sz,
			 ",\"stack\":[],\"stack_truncated\":1");
	}
}

/*
 * Log one JSON record per SGE for a send work request.
 *
 * Each JSON line contains the following fields:
 *   kind        - always "send"
 *   ts_ns       - CLOCK_MONOTONIC timestamp in nanoseconds at the time of the post
 *   pid         - process ID of the calling process
 *   tid         - kernel thread ID (gettid) of the calling thread
 *   qp          - QP pointer (hex address of struct ibv_qp)
 *   qp_num      - hardware QP number
 *   qp_type     - QP transport type (IBV_QPT_RC=2, IBV_QPT_UC=3, IBV_QPT_UD=4, etc.)
 *   opcode      - send opcode (IBV_WR_SEND=0, IBV_WR_RDMA_WRITE=1,
 *                              IBV_WR_RDMA_READ=2, IBV_WR_ATOMIC_CMP_AND_SWP=3,
 *                              IBV_WR_ATOMIC_FETCH_AND_ADD=4, etc.)
 *   send_flags  - bitmask of send flags (IBV_SEND_FENCE=1, IBV_SEND_SIGNALED=2,
 *                                        IBV_SEND_SOLICITED=4, IBV_SEND_INLINE=8)
 *   wr_id       - user-supplied work request ID (echoed back in the completion)
 *   num_sge     - total number of SGEs in this work request
 *   sge_idx     - index of this SGE within the scatter/gather list (-1 if num_sge==0)
 *   addr        - virtual address of this SGE's buffer (0 if num_sge==0)
 *   len         - byte length of this SGE's buffer (0 if num_sge==0)
 *   lkey        - local memory region key for this SGE (0 if num_sge==0)
 *   stack       - (optional) JSON array of call-stack frames, present only when
 *                 MLX5_WRTRACE_STACK=1; each entry is in addr2line-compatible
 *                 "lib(sym+offset) [ip]" format
 *   stack_truncated - (optional, value 1) present when the stack array was cut
 *                     short due to the fixed-size buffer
 */
void mlx5_wrtrace_log_send_sges(struct ibv_qp *ibqp,
				const struct ibv_send_wr *wr)
{
	unsigned long long ts;
	long tid;
	int i;
	char stack_json[MLX5_WRTRACE_STACK_JSON_SIZE];

	if (!mlx5_wrtrace_enabled)
		return;

	ts = mlx5_wrtrace_ts_ns();
	tid = mlx5_wrtrace_gettid();
	mlx5_wrtrace_build_stack_json(stack_json, sizeof(stack_json));

	pthread_mutex_lock(&mlx5_wrtrace_lock);
	if (!wr->num_sge) {
		fprintf(mlx5_wrtrace_fp,
			"{\"kind\":\"send\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
			"\"qp\":\"%p\",\"qp_num\":%u,\"qp_type\":%d,\"opcode\":%d,"
			"\"send_flags\":%u,\"wr_id\":%llu,\"num_sge\":%d,"
			"\"sge_idx\":-1,\"addr\":0,\"len\":0,\"lkey\":0%s}\n",
			ts, getpid(), tid, (void *)ibqp, ibqp->qp_num,
			(int)ibqp->qp_type, (int)wr->opcode,
			(unsigned int)wr->send_flags,
			(unsigned long long)wr->wr_id, wr->num_sge,
			stack_json);
		pthread_mutex_unlock(&mlx5_wrtrace_lock);
		return;
	}

	for (i = 0; i < wr->num_sge; ++i) {
		const struct ibv_sge *sge = &wr->sg_list[i];

		fprintf(mlx5_wrtrace_fp,
			"{\"kind\":\"send\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
			"\"qp\":\"%p\",\"qp_num\":%u,\"qp_type\":%d,\"opcode\":%d,"
			"\"send_flags\":%u,\"wr_id\":%llu,\"num_sge\":%d,"
			"\"sge_idx\":%d,\"addr\":%llu,\"len\":%u,\"lkey\":%u%s}\n",
			ts, getpid(), tid, (void *)ibqp, ibqp->qp_num,
			(int)ibqp->qp_type, (int)wr->opcode,
			(unsigned int)wr->send_flags,
			(unsigned long long)wr->wr_id, wr->num_sge, i,
			(unsigned long long)sge->addr, sge->length, sge->lkey,
			stack_json);
	}
	pthread_mutex_unlock(&mlx5_wrtrace_lock);
}

/*
 * Log one JSON record per SGE for a receive work request.
 *
 * Each JSON line contains the following fields:
 *   kind        - always "recv"
 *   ts_ns       - CLOCK_MONOTONIC timestamp in nanoseconds at the time of the post
 *   pid         - process ID of the calling process
 *   tid         - kernel thread ID (gettid) of the calling thread
 *   qp          - QP pointer (hex address of struct ibv_qp)
 *   qp_num      - hardware QP number
 *   qp_type     - QP transport type (IBV_QPT_RC=2, IBV_QPT_UC=3, IBV_QPT_UD=4, etc.)
 *   wr_id       - user-supplied work request ID (echoed back in the completion)
 *                 NOTE: recv WRs have no opcode or send_flags fields
 *   num_sge     - total number of SGEs in this work request
 *   sge_idx     - index of this SGE within the scatter/gather list (-1 if num_sge==0)
 *   addr        - virtual address of this SGE's receive buffer (0 if num_sge==0)
 *   len         - byte length of this SGE's receive buffer (0 if num_sge==0)
 *   lkey        - local memory region key for this SGE (0 if num_sge==0)
 *   stack       - (optional) JSON array of call-stack frames, present only when
 *                 MLX5_WRTRACE_STACK=1; each entry is in addr2line-compatible
 *                 "lib(sym+offset) [ip]" format
 *   stack_truncated - (optional, value 1) present when the stack array was cut
 *                     short due to the fixed-size buffer
 */
void mlx5_wrtrace_log_recv_sges(struct ibv_qp *ibqp,
				const struct ibv_recv_wr *wr)
{
	unsigned long long ts;
	long tid;
	int i;
	char stack_json[MLX5_WRTRACE_STACK_JSON_SIZE];

	if (!mlx5_wrtrace_enabled)
		return;

	ts = mlx5_wrtrace_ts_ns();
	tid = mlx5_wrtrace_gettid();
	mlx5_wrtrace_build_stack_json(stack_json, sizeof(stack_json));

	pthread_mutex_lock(&mlx5_wrtrace_lock);
	if (!wr->num_sge) {
		fprintf(mlx5_wrtrace_fp,
			"{\"kind\":\"recv\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
			"\"qp\":\"%p\",\"qp_num\":%u,\"qp_type\":%d,\"wr_id\":%llu,\"num_sge\":%d,"
			"\"sge_idx\":-1,\"addr\":0,\"len\":0,\"lkey\":0%s}\n",
			ts, getpid(), tid, (void *)ibqp, ibqp->qp_num,
			(int)ibqp->qp_type, (unsigned long long)wr->wr_id,
			wr->num_sge, stack_json);
		pthread_mutex_unlock(&mlx5_wrtrace_lock);
		return;
	}

	for (i = 0; i < wr->num_sge; ++i) {
		const struct ibv_sge *sge = &wr->sg_list[i];

		fprintf(mlx5_wrtrace_fp,
			"{\"kind\":\"recv\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
			"\"qp\":\"%p\",\"qp_num\":%u,\"qp_type\":%d,\"wr_id\":%llu,\"num_sge\":%d,"
			"\"sge_idx\":%d,\"addr\":%llu,\"len\":%u,\"lkey\":%u%s}\n",
			ts, getpid(), tid, (void *)ibqp, ibqp->qp_num,
			(int)ibqp->qp_type, (unsigned long long)wr->wr_id,
			wr->num_sge, i,
			(unsigned long long)sge->addr, sge->length, sge->lkey,
			stack_json);
	}
	pthread_mutex_unlock(&mlx5_wrtrace_lock);
}

/*
 * Log a host-memory MR registration event.
 *
 * JSON fields:
 *   kind    - always "reg_mr"
 *   ts_ns   - CLOCK_MONOTONIC timestamp in nanoseconds
 *   pid/tid - process / kernel thread IDs
 *   lkey    - local key assigned by the HCA (used in WQE SGEs)
 *   rkey    - remote key (used by the remote side for RDMA ops)
 *   addr    - virtual base address of the registered memory region
 *   length  - byte size of the MR
 *   access  - IBV_ACCESS_* bitmask (LOCAL_WRITE=1, REMOTE_WRITE=2,
 *             REMOTE_READ=4, REMOTE_ATOMIC=8, etc.)
 *   stack   - (optional) call-stack, present when MLX5_WRTRACE_STACK=1
 */
void mlx5_wrtrace_log_reg_mr(struct ibv_mr *ibmr, int access)
{
	unsigned long long ts;
	long tid;
	char stack_json[MLX5_WRTRACE_STACK_JSON_SIZE];

	mlx5_wrtrace_ensure_init();
	if (!mlx5_wrtrace_enabled)
		return;

	ts = mlx5_wrtrace_ts_ns();
	tid = mlx5_wrtrace_gettid();
	mlx5_wrtrace_build_stack_json(stack_json, sizeof(stack_json));

	pthread_mutex_lock(&mlx5_wrtrace_lock);
	fprintf(mlx5_wrtrace_fp,
		"{\"kind\":\"reg_mr\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
		"\"lkey\":%u,\"rkey\":%u,\"addr\":%llu,\"length\":%zu,\"access\":%d%s}\n",
		ts, getpid(), tid,
		ibmr->lkey, ibmr->rkey,
		(unsigned long long)(uintptr_t)ibmr->addr, ibmr->length, access,
		stack_json);
	pthread_mutex_unlock(&mlx5_wrtrace_lock);
}

/*
 * Log a DMA-buf MR registration event (GPU / DMA-buf backed memory).
 *
 * JSON fields:
 *   kind      - always "reg_dmabuf_mr"
 *   ts_ns     - CLOCK_MONOTONIC timestamp in nanoseconds
 *   pid/tid   - process / kernel thread IDs
 *   lkey      - local key assigned by the HCA
 *   rkey      - remote key
 *   offset    - byte offset within the DMA-buf object where the MR starts
 *   length    - byte size of the MR
 *   iova      - I/O virtual address the HCA will use for the mapping
 *   dmabuf_fd - file descriptor of the DMA-buf (identifies the GPU buffer)
 *   access    - IBV_ACCESS_* bitmask
 *   stack     - (optional) call-stack, present when MLX5_WRTRACE_STACK=1
 */
void mlx5_wrtrace_log_reg_dmabuf_mr(struct ibv_mr *ibmr, uint64_t offset,
				     uint64_t iova, int fd, int access)
{
	unsigned long long ts;
	long tid;
	char stack_json[MLX5_WRTRACE_STACK_JSON_SIZE];

	mlx5_wrtrace_ensure_init();
	if (!mlx5_wrtrace_enabled)
		return;

	ts = mlx5_wrtrace_ts_ns();
	tid = mlx5_wrtrace_gettid();
	mlx5_wrtrace_build_stack_json(stack_json, sizeof(stack_json));

	pthread_mutex_lock(&mlx5_wrtrace_lock);
	fprintf(mlx5_wrtrace_fp,
		"{\"kind\":\"reg_dmabuf_mr\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
		"\"lkey\":%u,\"rkey\":%u,\"offset\":%llu,\"length\":%zu,"
		"\"iova\":%llu,\"dmabuf_fd\":%d,\"access\":%d%s}\n",
		ts, getpid(), tid,
		ibmr->lkey, ibmr->rkey,
		(unsigned long long)offset, ibmr->length,
		(unsigned long long)iova, fd, access,
		stack_json);
	pthread_mutex_unlock(&mlx5_wrtrace_lock);
}

/*
 * Log a MR deregistration event.
 *
 * JSON fields:
 *   kind    - always "dereg_mr"
 *   ts_ns   - CLOCK_MONOTONIC timestamp in nanoseconds
 *   pid/tid - process / kernel thread IDs
 *   lkey    - local key being freed (matches the lkey in the prior reg_mr record
 *             and in all send/recv SGE records that used this MR)
 *   rkey    - remote key being freed
 *   addr    - virtual base address of the MR
 *   length  - byte size of the MR
 *
 * No stack field: dereg is not a hot path and the lkey alone is sufficient
 * to correlate with the corresponding reg_mr and WQE records.
 */
void mlx5_wrtrace_log_dereg_mr(struct ibv_mr *ibmr)
{
	unsigned long long ts;
	long tid;

	mlx5_wrtrace_ensure_init();
	if (!mlx5_wrtrace_enabled)
		return;

	ts = mlx5_wrtrace_ts_ns();
	tid = mlx5_wrtrace_gettid();

	pthread_mutex_lock(&mlx5_wrtrace_lock);
	fprintf(mlx5_wrtrace_fp,
		"{\"kind\":\"dereg_mr\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%ld,"
		"\"lkey\":%u,\"rkey\":%u,\"addr\":%llu,\"length\":%zu}\n",
		ts, getpid(), tid,
		ibmr->lkey, ibmr->rkey,
		(unsigned long long)(uintptr_t)ibmr->addr, ibmr->length);
	pthread_mutex_unlock(&mlx5_wrtrace_lock);
}
