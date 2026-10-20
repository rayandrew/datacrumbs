#pragma once
#include <datacrumbs/datacrumbs_config.h>

#if defined(DATACRUMBS_BPFTIME_COMPATIBLE_FLAG) && (DATACRUMBS_BPFTIME_COMPATIBLE_FLAG == 1)
#include <cstddef>
#include <functional>
#include <string>

struct bpf_object;

namespace datacrumbs {

// Mirrors the two generic uprobe programs and their maps from the loaded skeleton into bpftime shm.
// Idempotent; initializes shm on first call. Returns 0 on success.
int bpftime_hot_init(struct bpf_object* obj);

// Registers a hot uprobe in bpftime: entry and exit attach points on binary+offset, bound to the
// mirrored programs with `cookie`, plus a copy of this cookie's config from kernel_cfg_fd into the
// bpftime config map. Returns 0 on success. The workload is instrumented by LD_PRELOAD-ing
// libbpftime-agent.so at launch; the server does not inject it.
int bpftime_hot_attach_uprobe(const std::string& binary, unsigned long offset,
                              unsigned long long cookie, int kernel_cfg_fd);

bool bpftime_hot_active();

// Non-blocking drain of the bpftime output ring into cb(ctx,data,size); call from the server's main
// poll loop so hot events feed the same (single-threaded) event_processor as the kernel ring.
void bpftime_hot_poll(int (*cb)(void*, void*, size_t), void* ctx);

// Mirror kernel pid_map (traced pids) -> bpftime pid_map so the in-target agent's need_tracing gate
// passes. Call periodically from the main loop (the pid set changes as processes start/stop).
void bpftime_hot_sync_pids(int kernel_pid_map_fd);

// Copies out and deletes every entry of the mirrored agg_map, calling fn(key, value) for each.
// Hot uprobes aggregate there, not in the kernel agg_map, and nothing else empties it. Returns
// the number of entries drained; *stranded counts entries listed but no longer reachable by key.
size_t bpftime_hot_drain_agg(const std::function<void(const void*, const void*)>& fn,
                             size_t* stranded);

// The mirrored agg_map's capacity: a drain that returns this many found the map full.
size_t bpftime_hot_agg_capacity();

// Hot hits the agent could not record, such as an entry refused by a full fn_pid_map. Counted
// apart from the kernel's failed_request, which the server reads separately.
uint32_t bpftime_hot_failed_events();

// The agent's count under one failed_request key, such as DATACRUMBS_RATE_DROPPED_KEY.
uint32_t bpftime_hot_count(uint32_t key);

}  // namespace datacrumbs
#endif
