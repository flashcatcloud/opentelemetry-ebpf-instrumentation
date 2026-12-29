// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/barrier.h>
#include <common/common.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/preempt_guard.h>
#include <common/ringbuf.h>
#include <common/scratch_mem.h>
#include <common/trace_helpers.h>

#include <generictracer/enterprise_trace.h>

#include <maps/server_traces.h>

#include <pid/pid.h>

enum {
    k_mqcc_failed = 2,
    k_mqrc_no_msg_available = 2033,
    k_mqod_object_name_offset = 12,
    k_mqmd_msgid_offset = 48,
    k_mqcno_version_offset = 4,
    k_mqcno_client_conn_offset_off = 12,
    k_mqcno_client_conn_ptr_off = 16,
    k_mqcd_channel_name_offset = 0,
    k_mqcd_short_conn_name_offset = 192,
    k_mqcd_conn_name_offset = 1024,
    k_ibmmq_scan_buf_len = 512,
    k_ibmmq_tp_tag_len = 12,  // "traceparent>"
    k_ibmmq_tp_val_len = 55,  // "00-<32hex>-<16hex>-<2hex>"
    k_ibmmq_dst_tag_len = 5,  // "<Dst>"
};

typedef struct ibmmq_conn_key {
    u32 pid;
    s32 hconn;
} ibmmq_conn_key_t;

typedef struct ibmmq_conn_info {
    unsigned char qmgr[k_ibmmq_qmgr_max_len];
    unsigned char channel[k_ibmmq_channel_max_len];
    unsigned char conn_name[k_ibmmq_conn_name_max_len];
} ibmmq_conn_info_t;

typedef struct ibmmq_conn_invocation {
    u64 hconn_ptr;
    u64 comp_code_ptr;
    ibmmq_conn_info_t info;
    u32 _pad;
} ibmmq_conn_invocation_t;

typedef struct ibmmq_obj_key {
    u32 pid;
    s32 hconn;
    s32 hobj;
    u32 _pad;
} ibmmq_obj_key_t;

typedef struct ibmmq_queue_name {
    unsigned char name[k_ibmmq_queue_max_len];
} ibmmq_queue_name_t;

typedef struct ibmmq_open_invocation {
    s32 hconn;
    u32 _pad;
    u64 hobj_ptr;
    u64 comp_code_ptr;
    ibmmq_queue_name_t queue;
} ibmmq_open_invocation_t;

typedef struct ibmmq_get_invocation {
    u64 start_monotime_ns;
    s32 hconn;
    s32 hobj;
    s32 buffer_len;
    u32 _pad;
    u64 msg_desc_ptr;
    u64 buffer_ptr;
    u64 data_len_ptr;
    u64 comp_code_ptr;
    u64 reason_ptr;
} ibmmq_get_invocation_t;

typedef struct ibmmq_put_invocation {
    u64 start_monotime_ns;
    s32 hconn;
    s32 hobj;
    s32 buffer_len;
    u32 _pad;
    u64 msg_desc_ptr;
    u64 comp_code_ptr;
    u64 reason_ptr;
    tp_info_t tp;
} ibmmq_put_invocation_t;

typedef struct ibmmq_scan_buf {
    unsigned char data[k_ibmmq_scan_buf_len];
} ibmmq_scan_buf_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, ibmmq_conn_key_t);
    __type(value, ibmmq_conn_info_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_conns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, ibmmq_conn_invocation_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_conn_invocations SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, ibmmq_obj_key_t);
    __type(value, ibmmq_queue_name_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_queues SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, ibmmq_open_invocation_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_open_invocations SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, ibmmq_get_invocation_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_get_invocations SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, ibmmq_put_invocation_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ibmmq_put_invocations SEC(".maps");

SCRATCH_MEM_TYPED(ibmmq_scan, ibmmq_scan_buf_t)

typedef struct ibmmq_rfh2_search_ctx {
    const unsigned char *buf;
    u32 max_pos;
    u32 tp_pos;
    u32 dst_pos;
    u8 find_dst;
    u8 _pad[3];
} ibmmq_rfh2_search_ctx_t;

static long ibmmq_find_rfh2_cb(u64 idx, void *arg) {
    ibmmq_rfh2_search_ctx_t *ctx = (ibmmq_rfh2_search_ctx_t *)arg;
    barrier_var(idx);
    if (idx >= ctx->max_pos || idx > k_ibmmq_scan_buf_len - k_ibmmq_tp_tag_len) {
        return 1;
    }
    const unsigned char *p = ctx->buf + idx;
    if (ctx->find_dst && ctx->dst_pos == 0xFFFFFFFFU &&
        p[0] == '<' && p[1] == 'D' && p[2] == 's' && p[3] == 't' && p[4] == '>') {
        ctx->dst_pos = (u32)(idx + k_ibmmq_dst_tag_len);
    }
    if (ctx->tp_pos == 0xFFFFFFFFU &&
        p[0] == 't' && p[1] == 'r' && p[2] == 'a' && p[3] == 'c' && p[4] == 'e' &&
        p[5] == 'p' && p[6] == 'a' && p[7] == 'r' && p[8] == 'e' && p[9] == 'n' &&
        p[10] == 't' && p[11] == '>') {
        ctx->tp_pos = (u32)(idx + k_ibmmq_tp_tag_len);
        if (!ctx->find_dst || ctx->dst_pos != 0xFFFFFFFFU) {
            return 1;
        }
    }
    return 0;
}

typedef struct ibmmq_copy_dst_ctx {
    const unsigned char *buf;
    unsigned char *dst;
    u32 start;
    u32 _pad;
} ibmmq_copy_dst_ctx_t;

static long ibmmq_copy_dst_cb(u64 idx, void *arg) {
    ibmmq_copy_dst_ctx_t *ctx = (ibmmq_copy_dst_ctx_t *)arg;
    barrier_var(idx);
    if (idx >= k_ibmmq_queue_max_len) {
        return 1;
    }
    u64 pos = (u64)ctx->start + idx;
    barrier_var(pos);
    if (pos >= k_ibmmq_scan_buf_len) {
        return 1;
    }
    unsigned char c = ctx->buf[pos];
    if (c == '<' || c == '\0' || c == '\r' || c == '\n') {
        return 1;
    }
    ctx->dst[idx] = c;
    return 0;
}

static __always_inline bool ibmmq_extract_rfh2_info(
    const void *user_buf, s32 data_len, tp_info_t *tp, unsigned char *dst_queue) {
    if (!user_buf || data_len < k_ibmmq_dst_tag_len + 1) {
        return false;
    }
    ibmmq_scan_buf_t *scan = ibmmq_scan_mem();
    if (!scan) {
        return false;
    }
    u32 read_len = (u32)data_len;
    if (read_len > k_ibmmq_scan_buf_len) {
        read_len = k_ibmmq_scan_buf_len;
    }
    __builtin_memset(scan->data, 0, sizeof(scan->data));
    if (bpf_probe_read_user(scan->data, read_len, user_buf) != 0) {
        return false;
    }

    u32 max_pos = read_len > k_ibmmq_tp_tag_len ? read_len - k_ibmmq_tp_tag_len : 0;
    if (max_pos > k_ibmmq_scan_buf_len - k_ibmmq_tp_tag_len) {
        max_pos = k_ibmmq_scan_buf_len - k_ibmmq_tp_tag_len;
    }

    ibmmq_rfh2_search_ctx_t sctx = {
        .buf = scan->data,
        .max_pos = max_pos + 1,
        .tp_pos = 0xFFFFFFFFU,
        .dst_pos = 0xFFFFFFFFU,
        .find_dst = (dst_queue && dst_queue[0] == 0) ? 1 : 0,
    };
    bpf_loop(k_ibmmq_scan_buf_len - k_ibmmq_tp_tag_len + 1, ibmmq_find_rfh2_cb, &sctx, 0);

    if (dst_queue && dst_queue[0] == 0) {
        u64 dst_pos = sctx.dst_pos;
        barrier_var(dst_pos);
        if (dst_pos < k_ibmmq_scan_buf_len) {
            ibmmq_copy_dst_ctx_t cctx = {
                .buf = scan->data,
                .dst = dst_queue,
                .start = (u32)dst_pos,
            };
            bpf_loop(k_ibmmq_queue_max_len, ibmmq_copy_dst_cb, &cctx, 0);
        }
    }

    u64 found_pos = sctx.tp_pos;
    barrier_var(found_pos);
    if (found_pos > k_ibmmq_scan_buf_len - k_ibmmq_tp_val_len) {
        return false;
    }

    const unsigned char *v = scan->data + found_pos;
    if (v[2] != '-' || v[35] != '-' || v[52] != '-') {
        return false;
    }

    decode_hex(tp->trace_id, v + 3, 32);
    decode_hex(tp->parent_id, v + 36, 16);
    decode_hex(&tp->flags, v + 53, 2);
    if (!valid_trace(tp->trace_id) || !valid_span(tp->parent_id)) {
        return false;
    }
    urand_bytes(tp->span_id, SPAN_ID_SIZE_BYTES);
    tp->ts = bpf_ktime_get_ns();
    return true;
}

static __always_inline void
ibmmq_lookup_queue(u32 pid, s32 hconn, s32 hobj, unsigned char dst[k_ibmmq_queue_max_len]) {
    const ibmmq_obj_key_t key = {
        .pid = pid,
        .hconn = hconn,
        .hobj = hobj,
    };
    const ibmmq_queue_name_t *q = bpf_map_lookup_elem(&ibmmq_queues, &key);
    if (q) {
        __builtin_memcpy(dst, q->name, k_ibmmq_queue_max_len);
    }
}

static __always_inline void
ibmmq_lookup_conn(u32 pid, s32 hconn, ibmmq_request_trace_t *event) {
    const ibmmq_conn_key_t key = {
        .pid = pid,
        .hconn = hconn,
    };
    const ibmmq_conn_info_t *ci = bpf_map_lookup_elem(&ibmmq_conns, &key);
    if (ci) {
        __builtin_memcpy(event->qmgr, ci->qmgr, k_ibmmq_qmgr_max_len);
        __builtin_memcpy(event->channel, ci->channel, k_ibmmq_channel_max_len);
        __builtin_memcpy(event->conn_name, ci->conn_name, k_ibmmq_conn_name_max_len);
    }
}

static __always_inline void
ibmmq_read_msgid(u64 msg_desc_ptr, u8 dst[k_ibmmq_msg_id_len]) {
    if (msg_desc_ptr) {
        bpf_probe_read_user(dst, k_ibmmq_msg_id_len, (const char *)msg_desc_ptr + k_mqmd_msgid_offset);
    }
}

static __always_inline void
ibmmq_read_qmgr(unsigned char dst[k_ibmmq_qmgr_max_len], const void *qmgr_ptr) {
    if (!qmgr_ptr) {
        return;
    }
    if (bpf_probe_read_user(dst, k_ibmmq_qmgr_max_len, qmgr_ptr) != 0) {
        bpf_probe_read_user_str(dst, k_ibmmq_qmgr_max_len, qmgr_ptr);
    }
}

static __always_inline void ibmmq_read_extra_args(
    struct pt_regs *ctx, u64 *arg7, u64 *arg8, u64 *arg9) {
#ifdef bpf_target_arm64
    if (arg7) {
        *arg7 = ((PT_REGS_ARM64 *)ctx)->regs[6];
    }
    if (arg8) {
        *arg8 = ((PT_REGS_ARM64 *)ctx)->regs[7];
    }
    if (arg9) {
        const u64 sp = PT_REGS_SP(ctx);
        bpf_probe_read_user(arg9, sizeof(*arg9), (const void *)sp);
    }
#elif defined(bpf_target_x86)
    const u64 sp = PT_REGS_SP(ctx);
    if (arg7) {
        bpf_probe_read_user(arg7, sizeof(*arg7), (const void *)(sp + 8));
    }
    if (arg8) {
        bpf_probe_read_user(arg8, sizeof(*arg8), (const void *)(sp + 16));
    }
    if (arg9) {
        bpf_probe_read_user(arg9, sizeof(*arg9), (const void *)(sp + 24));
    }
#endif
}

SEC("uprobe/libmqic_r.so:MQCONN")
int GUARDED_PROG(obi_uprobe_ibmmq_conn, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    ibmmq_conn_invocation_t inv = {
        .hconn_ptr = PT_REGS_PARM2(ctx),
        .comp_code_ptr = PT_REGS_PARM3(ctx),
    };
    ibmmq_read_qmgr(inv.info.qmgr, (const void *)PT_REGS_PARM1(ctx));
    bpf_map_update_elem(&ibmmq_conn_invocations, &id, &inv, BPF_ANY);
    return 0;
}

SEC("uprobe/libmqic_r.so:MQCONNX")
int GUARDED_PROG(obi_uprobe_ibmmq_connx, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    ibmmq_conn_invocation_t inv = {
        .hconn_ptr = PT_REGS_PARM3(ctx),
        .comp_code_ptr = PT_REGS_PARM4(ctx),
    };
    ibmmq_read_qmgr(inv.info.qmgr, (const void *)PT_REGS_PARM1(ctx));
    const char *cno_ptr = (const char *)PT_REGS_PARM2(ctx);
    if (cno_ptr) {
        s32 version = 0;
        if (bpf_probe_read_user(&version, sizeof(version), cno_ptr + k_mqcno_version_offset) == 0 &&
            version >= 2) {
            u64 cd_ptr = 0;
            bpf_probe_read_user(&cd_ptr, sizeof(cd_ptr), cno_ptr + k_mqcno_client_conn_ptr_off);
            if (!cd_ptr) {
                s32 cd_off = 0;
                if (bpf_probe_read_user(&cd_off, sizeof(cd_off), cno_ptr + k_mqcno_client_conn_offset_off) == 0 &&
                    cd_off != 0) {
                    cd_ptr = (u64)(cno_ptr + cd_off);
                }
            }
            if (cd_ptr) {
                bpf_probe_read_user(inv.info.channel, sizeof(inv.info.channel), (const char *)cd_ptr + k_mqcd_channel_name_offset);
                bpf_probe_read_user(inv.info.conn_name, sizeof(inv.info.conn_name), (const char *)cd_ptr + k_mqcd_conn_name_offset);
                if (inv.info.conn_name[0] == '\0' || inv.info.conn_name[0] == ' ') {
                    bpf_probe_read_user(inv.info.conn_name, 20, (const char *)cd_ptr + k_mqcd_short_conn_name_offset);
                }
            }
        }
    }
    bpf_map_update_elem(&ibmmq_conn_invocations, &id, &inv, BPF_ANY);
    return 0;
}

SEC("uretprobe/libmqic_r.so:MQCONN")
int GUARDED_PROG(obi_uretprobe_ibmmq_conn, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    ibmmq_conn_invocation_t *inv = bpf_map_lookup_elem(&ibmmq_conn_invocations, &id);
    if (!inv) {
        return 0;
    }
    s32 comp_code = k_mqcc_failed;
    if (inv->comp_code_ptr) {
        bpf_probe_read_user(&comp_code, sizeof(comp_code), (const void *)inv->comp_code_ptr);
    }
    if (comp_code != k_mqcc_failed && inv->hconn_ptr) {
        s32 hconn = 0;
        if (bpf_probe_read_user(&hconn, sizeof(hconn), (const void *)inv->hconn_ptr) == 0) {
            const ibmmq_conn_key_t key = {
                .pid = (u32)(id >> 32),
                .hconn = hconn,
            };
            bpf_map_update_elem(&ibmmq_conns, &key, &inv->info, BPF_ANY);
        }
    }
    bpf_map_delete_elem(&ibmmq_conn_invocations, &id);
    return 0;
}

SEC("uprobe/libmqic_r.so:MQDISC")
int GUARDED_PROG(obi_uprobe_ibmmq_disc, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    const void *hconn_ptr = (const void *)PT_REGS_PARM1(ctx);
    s32 hconn = 0;
    if (hconn_ptr && bpf_probe_read_user(&hconn, sizeof(hconn), hconn_ptr) == 0) {
        const ibmmq_conn_key_t key = {
            .pid = (u32)(id >> 32),
            .hconn = hconn,
        };
        bpf_map_delete_elem(&ibmmq_conns, &key);
    }
    return 0;
}

SEC("uprobe/libmqic_r.so:MQOPEN")
int GUARDED_PROG(obi_uprobe_ibmmq_open, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    ibmmq_open_invocation_t inv = {
        .hconn = (s32)PT_REGS_PARM1(ctx),
        .hobj_ptr = PT_REGS_PARM4(ctx),
        .comp_code_ptr = PT_REGS_PARM5(ctx),
    };
    const void *obj_desc = (const void *)PT_REGS_PARM2(ctx);
    if (obj_desc) {
        bpf_probe_read_user(
            inv.queue.name, sizeof(inv.queue.name), (const char *)obj_desc + k_mqod_object_name_offset);
    }
    bpf_map_update_elem(&ibmmq_open_invocations, &id, &inv, BPF_ANY);
    return 0;
}

SEC("uretprobe/libmqic_r.so:MQOPEN")
int GUARDED_PROG(obi_uretprobe_ibmmq_open, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    ibmmq_open_invocation_t *inv = bpf_map_lookup_elem(&ibmmq_open_invocations, &id);
    if (!inv) {
        return 0;
    }
    s32 comp_code = k_mqcc_failed;
    if (inv->comp_code_ptr) {
        bpf_probe_read_user(&comp_code, sizeof(comp_code), (const void *)inv->comp_code_ptr);
    }
    if (comp_code != k_mqcc_failed && inv->hobj_ptr) {
        s32 hobj = 0;
        if (bpf_probe_read_user(&hobj, sizeof(hobj), (const void *)inv->hobj_ptr) == 0) {
            const ibmmq_obj_key_t key = {
                .pid = (u32)(id >> 32),
                .hconn = inv->hconn,
                .hobj = hobj,
            };
            bpf_map_update_elem(&ibmmq_queues, &key, &inv->queue, BPF_ANY);
        }
    }
    bpf_map_delete_elem(&ibmmq_open_invocations, &id);
    return 0;
}

SEC("uprobe/libmqic_r.so:MQCLOSE")
int GUARDED_PROG(obi_uprobe_ibmmq_close, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    const void *hobj_ptr = (const void *)PT_REGS_PARM2(ctx);
    s32 hobj = 0;
    if (hobj_ptr && bpf_probe_read_user(&hobj, sizeof(hobj), hobj_ptr) == 0) {
        const ibmmq_obj_key_t key = {
            .pid = (u32)(id >> 32),
            .hconn = (s32)PT_REGS_PARM1(ctx),
            .hobj = hobj,
        };
        bpf_map_delete_elem(&ibmmq_queues, &key);
    }
    return 0;
}

SEC("uprobe/libmqic_r.so:MQGET")
int GUARDED_PROG(obi_uprobe_ibmmq_get, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    // Clear any stale consumer trace context left on this worker thread from a previous MQGET.
    trace_key_t tkey = {};
    trace_key_from_pid_tid(&tkey);
    tp_info_pid_t *prev = bpf_map_lookup_elem(&server_traces, &tkey);
    if (prev && prev->req_type == k_event_type_ibmmq_consumer) {
        bpf_map_delete_elem(&server_traces, &tkey);
    }

    ibmmq_get_invocation_t inv = {
        .start_monotime_ns = bpf_ktime_get_ns(),
        .hconn = (s32)PT_REGS_PARM1(ctx),
        .hobj = (s32)PT_REGS_PARM2(ctx),
        .msg_desc_ptr = PT_REGS_PARM3(ctx),
        .buffer_len = (s32)PT_REGS_PARM5(ctx),
        .buffer_ptr = PT_REGS_PARM6(ctx),
    };
    ibmmq_read_extra_args(ctx, &inv.data_len_ptr, &inv.comp_code_ptr, &inv.reason_ptr);
    bpf_map_update_elem(&ibmmq_get_invocations, &id, &inv, BPF_ANY);
    return 0;
}

static __always_inline int ibmmq_handle_get_return(bool use_bpf_loop) {
    const u64 id = bpf_get_current_pid_tgid();
    ibmmq_get_invocation_t *inv = bpf_map_lookup_elem(&ibmmq_get_invocations, &id);
    if (!inv) {
        return 0;
    }

    s32 comp_code = 0;
    s32 reason = 0;
    s32 data_len = 0;
    if (inv->comp_code_ptr) {
        bpf_probe_read_user(&comp_code, sizeof(comp_code), (const void *)inv->comp_code_ptr);
    }
    if (inv->reason_ptr) {
        bpf_probe_read_user(&reason, sizeof(reason), (const void *)inv->reason_ptr);
    }
    if (inv->data_len_ptr) {
        bpf_probe_read_user(&data_len, sizeof(data_len), (const void *)inv->data_len_ptr);
    }

    // Empty poll (MQRC_NO_MSG_AVAILABLE = 2033) is normal and not an error span
    if (comp_code == k_mqcc_failed && reason == k_mqrc_no_msg_available) {
        bpf_map_delete_elem(&ibmmq_get_invocations, &id);
        return 0;
    }

    u32 pid = (u32)(id >> 32);
    ibmmq_queue_name_t queue = {};
    ibmmq_lookup_queue(pid, inv->hconn, inv->hobj, queue.name);
    bool queue_was_missing = (queue.name[0] == 0);

    tp_info_t tp = {};
    s32 effective_len = data_len;
    if (inv->buffer_len > 0 && (effective_len <= 0 || effective_len > inv->buffer_len)) {
        effective_len = inv->buffer_len;
    }
    if (!use_bpf_loop || comp_code == k_mqcc_failed ||
        !ibmmq_extract_rfh2_info((const void *)inv->buffer_ptr, effective_len, &tp, queue.name)) {
        enterprise_client_trace(&tp);
    }

    if (queue_was_missing && queue.name[0] != 0) {
        const ibmmq_obj_key_t qkey = {
            .pid = pid,
            .hconn = inv->hconn,
            .hobj = inv->hobj,
        };
        bpf_map_update_elem(&ibmmq_queues, &qkey, &queue, BPF_ANY);
    }

    ibmmq_request_trace_t *event = events_ringbuf_reserve(sizeof(*event), 0);
    if (event) {
        __builtin_memset(event, 0, sizeof(*event));
        event->type = k_event_type_ibmmq_consumer;
        event->status = (comp_code == k_mqcc_failed);
        event->reason = reason;
        event->body_size = data_len > 0 ? data_len : 0;
        event->start_monotime_ns = inv->start_monotime_ns;
        event->end_monotime_ns = bpf_ktime_get_ns();
        event->tp = tp;
        task_pid(&event->pid);
        __builtin_memcpy(event->queue, queue.name, k_ibmmq_queue_max_len);
        ibmmq_lookup_conn(pid, inv->hconn, event);
        ibmmq_read_msgid(inv->msg_desc_ptr, event->msg_id);
        bpf_ringbuf_submit(event, get_flags());
    }

    // Bind consumer trace context to this worker thread so downstream HTTP/SQL/OCI calls continue the trace,
    // without clobbering an active outer HTTP/Tuxedo server trace on the same thread.
    if (comp_code != k_mqcc_failed) {
        trace_key_t key = {};
        trace_key_from_pid_tid(&key);
        tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &key);
        if (!existing || existing->req_type == k_event_type_ibmmq_consumer) {
            tp_info_pid_t active = {
                .tp = tp,
                .pid = pid_from_pid_tgid(id),
                .valid = 1,
                .req_type = k_event_type_ibmmq_consumer,
            };
            bpf_map_update_elem(&server_traces, &key, &active, BPF_ANY);
        }
    }

    bpf_map_delete_elem(&ibmmq_get_invocations, &id);
    return 0;
}

SEC("uretprobe/libmqic_r.so:MQGET")
int GUARDED_PROG(obi_uretprobe_ibmmq_get, struct pt_regs *, ctx) {
    (void)ctx;
    return ibmmq_handle_get_return(true);
}

SEC("uretprobe/libmqic_r.so:MQGET")
int GUARDED_PROG(obi_uretprobe_ibmmq_get_legacy, struct pt_regs *, ctx) {
    (void)ctx;
    return ibmmq_handle_get_return(false);
}

SEC("uprobe/libmqic_r.so:MQPUT")
int GUARDED_PROG(obi_uprobe_ibmmq_put, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }
    ibmmq_put_invocation_t inv = {
        .start_monotime_ns = bpf_ktime_get_ns(),
        .hconn = (s32)PT_REGS_PARM1(ctx),
        .hobj = (s32)PT_REGS_PARM2(ctx),
        .msg_desc_ptr = PT_REGS_PARM3(ctx),
        .buffer_len = (s32)PT_REGS_PARM5(ctx),
    };
    ibmmq_read_extra_args(ctx, &inv.comp_code_ptr, &inv.reason_ptr, NULL);
    enterprise_client_trace(&inv.tp);
    bpf_map_update_elem(&ibmmq_put_invocations, &id, &inv, BPF_ANY);
    return 0;
}

SEC("uretprobe/libmqic_r.so:MQPUT")
int GUARDED_PROG(obi_uretprobe_ibmmq_put, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    ibmmq_put_invocation_t *inv = bpf_map_lookup_elem(&ibmmq_put_invocations, &id);
    if (!inv) {
        return 0;
    }

    s32 comp_code = 0;
    s32 reason = 0;
    if (inv->comp_code_ptr) {
        bpf_probe_read_user(&comp_code, sizeof(comp_code), (const void *)inv->comp_code_ptr);
    }
    if (inv->reason_ptr) {
        bpf_probe_read_user(&reason, sizeof(reason), (const void *)inv->reason_ptr);
    }

    u32 pid = (u32)(id >> 32);
    ibmmq_request_trace_t *event = events_ringbuf_reserve(sizeof(*event), 0);
    if (event) {
        __builtin_memset(event, 0, sizeof(*event));
        event->type = k_event_type_ibmmq_producer;
        event->status = (comp_code == k_mqcc_failed);
        event->reason = reason;
        event->body_size = inv->buffer_len > 0 ? inv->buffer_len : 0;
        event->start_monotime_ns = inv->start_monotime_ns;
        event->end_monotime_ns = bpf_ktime_get_ns();
        event->tp = inv->tp;
        task_pid(&event->pid);
        ibmmq_lookup_queue(pid, inv->hconn, inv->hobj, event->queue);
        ibmmq_lookup_conn(pid, inv->hconn, event);
        ibmmq_read_msgid(inv->msg_desc_ptr, event->msg_id);
        bpf_ringbuf_submit(event, get_flags());
    }

    bpf_map_delete_elem(&ibmmq_put_invocations, &id);
    return 0;
}
