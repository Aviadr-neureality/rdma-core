/*
 * mlx5_wrtrace.h — Work-Request Trace logging module for the mlx5 provider.
 *
 * Activated at runtime by setting MLX5_WRTRACE=1.  All events are written as
 * newline-delimited JSON to the file named by MLX5_WRTRACE_OUT (default:
 * stderr). The filename may contain %d which is substituted with the PID.
 *
 * Optional call-stack capture is enabled with MLX5_WRTRACE_STACK=1.
 *   MLX5_WRTRACE_STACK_DEPTH=N  (default 8)  — frames to capture
 *   MLX5_WRTRACE_STACK_SKIP=N   (default 3)  — innermost frames to skip
 *
 * Event kinds emitted:
 *   send          — ibv_post_send, one record per SGE
 *   recv          — ibv_post_recv, one record per SGE
 *   reg_mr        — ibv_reg_mr / ibv_reg_mr_ex
 *   reg_dmabuf_mr — ibv_reg_dmabuf_mr (GPU / DMA-buf backed MR)
 *   dereg_mr      — ibv_dereg_mr
 */

#ifndef MLX5_WRTRACE_H
#define MLX5_WRTRACE_H

#include <infiniband/verbs.h>
#include <stdint.h>
#include <stddef.h>

/* Buffer size for the serialised stack JSON fragment (used by callers that
 * need to build the stack string before acquiring the log mutex).           */
#define MLX5_WRTRACE_STACK_JSON_SIZE 4096

/*
 * Exposed so that hot-path callers (post_send / post_recv) can check whether
 * tracing is active with a single load, avoiding a function-call overhead.
 */
extern int mlx5_wrtrace_enabled;

/* --- Lifecycle ----------------------------------------------------------- */

/*
 * Call once before the first log event.  Uses pthread_once internally so
 * it is safe to call on every post_send / post_recv entry.
 */
void mlx5_wrtrace_ensure_init(void);

/* --- Stack helper -------------------------------------------------------- */

/*
 * Fill *stack_json* with a JSON fragment of the form
 *   ,\"stack\":[\"frame0\",\"frame1\",...]
 * or an empty string when stack capture is disabled.
 * The buffer must be at least MLX5_WRTRACE_STACK_JSON_SIZE bytes.
 */
void mlx5_wrtrace_build_stack_json(char *stack_json, size_t stack_json_sz);

/* --- WQE loggers (hot path) ---------------------------------------------- */

/*
 * Log one JSON record per SGE for a send work request.
 * The function checks mlx5_wrtrace_enabled and returns immediately when
 * tracing is off, so callers need not guard the call.
 */
void mlx5_wrtrace_log_send_sges(struct ibv_qp *ibqp,
				const struct ibv_send_wr *wr);

/*
 * Log one JSON record per SGE for a receive work request.
 */
void mlx5_wrtrace_log_recv_sges(struct ibv_qp *ibqp,
				const struct ibv_recv_wr *wr);

/* --- MR lifecycle loggers ------------------------------------------------ */

/*
 * Log a host-memory MR registration (ibv_reg_mr / ibv_reg_mr_ex).
 *   access — IBV_ACCESS_* bitmask passed to the registration call
 */
void mlx5_wrtrace_log_reg_mr(struct ibv_mr *ibmr, int access);

/*
 * Log a DMA-buf MR registration (ibv_reg_dmabuf_mr, GPU memory).
 *   offset — byte offset within the DMA-buf object
 *   iova   — I/O virtual address used by the HCA
 *   fd     — DMA-buf file descriptor identifying the GPU buffer
 *   access — IBV_ACCESS_* bitmask
 */
void mlx5_wrtrace_log_reg_dmabuf_mr(struct ibv_mr *ibmr, uint64_t offset,
				     uint64_t iova, int fd, int access);

/*
 * Log a MR deregistration (ibv_dereg_mr).
 * The lkey / rkey in the record match the corresponding reg_mr event and
 * the lkey referenced in send / recv SGE records.
 */
void mlx5_wrtrace_log_dereg_mr(struct ibv_mr *ibmr);

#endif /* MLX5_WRTRACE_H */
