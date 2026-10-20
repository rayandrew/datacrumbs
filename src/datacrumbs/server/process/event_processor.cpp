
#include <datacrumbs/common/constants.h>
#include <datacrumbs/common/data_structures.h>
#include <datacrumbs/common/logging.h>
#include <datacrumbs/common/runtime_configuration_manager.h>
#include <datacrumbs/common/singleton.h>
#include <datacrumbs/common/typedefs.h>
#include <datacrumbs/common/utils.h>
#include <datacrumbs/datacrumbs_config.h>
#include <datacrumbs/server/bpf/shared.h>
#include <datacrumbs/server/process/event_processor.h>
#include <datacrumbs/server/process/processing/general_event.h>
#include <datacrumbs/server/process/processing/usdt_event.h>
#include <datacrumbs/server/process/writer/chrome_writer.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>

#define GET_DATA_FUNCTION(INDEX)                                       \
  auto write_event = get_data_##INDEX(data, event_index.fetch_add(1)); \
  if (write_event != nullptr) {                                        \
    writer->push_event(write_event);                                   \
  }

namespace datacrumbs {

namespace {

bool is_char_pointer_type(const std::string& c_type) {
  return c_type.find("char *") != std::string::npos ||
         c_type.find("const char *") != std::string::npos;
}

std::unique_ptr<DataCrumbsArgs> build_runtime_args(
    const generic_event_t* event, const datacrumbs::RuntimeEventMetadata* metadata) {
  if (event == nullptr || metadata == nullptr || metadata->arg_specs.empty()) {
    return nullptr;
  }

  auto args = std::make_unique<DataCrumbsArgs>();
  const unsigned int arg_count =
      std::min<unsigned int>(event->arg_count, metadata->arg_specs.size());
  for (unsigned int index = 0; index < arg_count; ++index) {
    const auto& spec = metadata->arg_specs[index];
    CapturedArgumentValue value;
    value.c_type = spec.c_type;
    value.is_pointer = spec.is_pointer;
    value.raw_value = event->args[index];
    value.data_status = event->arg_data_status[index];
    const unsigned int data_len = std::min<unsigned int>(
        event->arg_data_len[index],
        is_char_pointer_type(spec.c_type) ? DATACRUMBS_MAX_CAPTURE_BYTES : 8U);
    value.bytes.assign(event->arg_data[index], event->arg_data[index] + data_len);

    std::string label = spec.label.empty() ? ("arg" + std::to_string(index + 1)) : spec.label;
    args->emplace(std::move(label), std::move(value));
  }
  return args;
}

// Emits raw user IPs as a ';'-joined hex "ustack" arg. Resolved offline against the binary and
// /proc/PID/maps.
void append_ustack(std::unique_ptr<DataCrumbsArgs>& args, int stack_fd, int stack_id) {
  if (stack_fd < 0 || stack_id < 0) return;
  unsigned long long ips[DATACRUMBS_STACK_DEPTH] = {};
  if (bpf_map_lookup_elem(stack_fd, &stack_id, ips) != 0) return;
  std::string s;
  for (int i = 0; i < DATACRUMBS_STACK_DEPTH && ips[i]; ++i) {
    char buf[24];
    snprintf(buf, sizeof(buf), "%s0x%llx", s.empty() ? "" : ";", ips[i]);
    s += buf;
  }
  if (s.empty()) return;
  if (!args) args = std::make_unique<DataCrumbsArgs>();
  args->emplace("ustack", s);
}

}  // namespace

EventProcessor::EventProcessor(const std::filesystem::path& probe_file) {
  (void)probe_file;
  configManager_ = datacrumbs::Singleton<datacrumbs::RuntimeConfigurationManager>::get_instance();
  writer_ = datacrumbs::Singleton<datacrumbs::ChromeWriter>::get_instance();
  if (!writer_) {
    DC_LOG_ERROR("Failed to create ChromeWriter instance");
  }
  failed_events = 0;
}

int EventProcessor::handle_event(void* data, size_t data_sz) {
  DC_LOG_TRACE("handle_event: start");

  if (!collecting.load(std::memory_order_relaxed)) return 0;  // attach still in progress

  // Stack samples share the ringbuf, tagged with a sentinel type. Sink the raw bytes for offline
  // unwinding; they are not chrome events.
  if (data != nullptr && *static_cast<const unsigned int*>(data) == DATACRUMBS_STACK_SAMPLE_TYPE) {
    if (!stack_sink_.is_open()) {
      std::string p = configManager_->stack_sample_log_dir + "/" +
                      configManager_->stack_sample_run_id + "/stack_samples.bin";
      stack_sink_.open(p, std::ios::binary | std::ios::app);
    }
    if (stack_sink_.is_open()) stack_sink_.write(static_cast<const char*>(data), data_sz);
    return 0;
  }

#if defined(DATACRUMBS_MODE) && (DATACRUMBS_MODE == 1)
  struct generic_event_t* event = (generic_event_t*)data;
#else
  struct profile_key_t* event = (profile_key_t*)((counter_event_t*)data)->key;
#endif
  unsigned int pid = event->id;

  if (pid == 0) {
    DC_LOG_DEBUG("handle_event: pid is 0, skipping event");
    return 0;
  }
  auto it = configManager_->category_map.find(event->event_id);
  if (it != configManager_->category_map.end()) {
    DC_LOG_DEBUG("%-6u  %-6llu  %s.%s", pid, event->event_id, it->second.first.c_str(),
                 it->second.second.c_str());
    auto writer = datacrumbs::Singleton<datacrumbs::ChromeWriter>::get_instance();
    if (!writer) {
      DC_LOG_ERROR("Failed to create ChromeWriter instance");
      return 1;
    }
#if defined(DATACRUMBS_MODE) && (DATACRUMBS_MODE == 1)
    auto metadata = configManager_->get_runtime_event_metadata(event->event_id);
    auto runtime_args = build_runtime_args(event, metadata);
    append_ustack(runtime_args, stack_map_fd_, event->stack_id);
    auto write_event = new datacrumbs::EventWithId(
        datacrumbs::TracePhase::COMPLETE, event_index.fetch_add(1), event->type, event->id,
        event->event_id, event->ts, event->dur, runtime_args.release());
    write_event->pmu_count = std::min<unsigned int>(event->pmu_count, DATACRUMBS_MAX_PMU);
    for (unsigned int i = 0; i < write_event->pmu_count; ++i) write_event->pmu[i] = event->pmu[i];
    writer->push_event(write_event);
#else
    if (event->type > 0) {
      if (event->type == 1) {
        GET_DATA_FUNCTION(1);
      }
#ifdef GET_DATA_2_EXISTS
      else if (event->type == 2) {
        GET_DATA_FUNCTION(2);
      }
#endif
#ifdef GET_DATA_3_EXISTS
      else if (event->type == 3) {
        GET_DATA_FUNCTION(3);
      }
#endif
#ifdef GET_DATA_4_EXISTS
      else if (event->type == 4) {
        GET_DATA_FUNCTION(4);
      }
#endif
#ifdef GET_DATA_5_EXISTS
      else if (event->type == 5) {
        GET_DATA_FUNCTION(5);
      }
#endif
#ifdef GET_DATA_6_EXISTS
      else if (event->type == 6) {
        GET_DATA_FUNCTION(6);
      }
#endif
#ifdef GET_DATA_7_EXISTS
      else if (event->type == 7) {
        GET_DATA_FUNCTION(7);
      }
#endif
#ifdef GET_DATA_8_EXISTS
      else if (event->type == 8) {
        GET_DATA_FUNCTION(8);
      }
#endif
#ifdef GET_DATA_9_EXISTS
      else if (event->type == 9) {
        GET_DATA_FUNCTION(9);
      }
#endif
#ifdef GET_DATA_10_EXISTS
      else if (event->type == 10) {
        GET_DATA_FUNCTION(10);
      }
#endif
      else {
        DC_LOG_WARN("Unknown event type: %u, skipping event", event->type);
        return 0;
      }
    } else {
      DC_LOG_WARN("Event type is not positive, skipping event");
      return 0;
    }
#endif
  } else {
    DC_LOG_WARN("No category found for event_id %llu", event->event_id);
  }
  DC_LOG_TRACE("handle_event: end");
  return 0;
}
int EventProcessor::update_filename(const char* filename, unsigned int hash) {
  if (processed_hashes_.find(hash) != processed_hashes_.end()) {
    DC_LOG_DEBUG("Filename %s with hash %u already processed, skipping", filename, hash);
    return 0;
  }
  auto file_str = utils::remove_non_utf8(filename);

  processed_hashes_.insert(hash);
  auto args = new DataCrumbsArgs();
  args->emplace("value", file_str);
  args->emplace("hash", hash);
  auto event = new datacrumbs::EventWithId(datacrumbs::TracePhase::METADATA,
                                           event_index.fetch_add(1), 0, 0, 0, 0, 0, args);
  if (writer_) {
    writer_->push_event(event);  // async path; metadata is order-independent
  }
  return 0;
}
int EventProcessor::finalize() {
  // How complete this trace is belongs in the trace: a reader must be able to see what the run
  // lost without the run's log beside it.
  if (writer_ != nullptr) {
    auto* args = new DataCrumbsArgs();
    args->emplace("health.events", static_cast<unsigned long long>(event_index.load()));
    args->emplace("health.failed", static_cast<unsigned long long>(failed_events));
    args->emplace("health.writer_stalls", static_cast<unsigned long long>(writer_->stall_count()));
    args->emplace("health.writer_stall_ns", static_cast<unsigned long long>(writer_->stall_ns()));
    args->emplace("health.writer_dropped", static_cast<unsigned long long>(writer_->dropped()));
    // What attach did: a layer with no records is either quiet or never watched, and only these
    // tell them apart.
    const auto cfg = Singleton<RuntimeConfigurationManager>::get_instance();
    args->emplace("health.probes_requested", cfg->probes_requested.load());
    args->emplace("health.probes_attached", cfg->probes_attached.load());
    args->emplace("health.probes_failed", cfg->probes_failed.load());
    args->emplace("health.hot_attached", cfg->hot_attached.load());
    args->emplace("health.agg_full_drains", cfg->agg_full_drains.load());
    args->emplace("health.agg_stranded_max", cfg->agg_stranded_max.load());
    args->emplace("health.hot_failed", cfg->hot_failed.load());
    args->emplace("health.rate_dropped", cfg->rate_dropped.load());
    const uint64_t id =
        Singleton<RuntimeConfigurationManager>::get_instance()->register_plugin_event(
            "datacrumbs", "server.health", "datacrumbs");
    struct timespec now {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    const unsigned long long ts =
        static_cast<unsigned long long>(now.tv_sec) * 1000000000ULL + now.tv_nsec;
    writer_->push_event(new datacrumbs::EventWithId(
        datacrumbs::TracePhase::COUNTER, event_index.fetch_add(1), 0, 0, id, ts, 0, args));
  }
  DC_LOG_PRINT("Collected %llu events and failed %d events",
               static_cast<unsigned long long>(event_index.load()), failed_events);
  // A stall here means the run collected nothing for that long; the trace looks quiet but was
  // blocked.
  if (writer_ != nullptr && writer_->stall_count() > 0) {
    DC_LOG_WARN(
        "writer backpressure held producers for %.1f s across %llu stalls and dropped %llu events; "
        "the trace is sampled over that period, not missing it",
        static_cast<double>(writer_->stall_ns()) / 1e9,
        static_cast<unsigned long long>(writer_->stall_count()),
        static_cast<unsigned long long>(writer_->dropped()));
    // Record this in the trace too; a trace reader does not see this log.
    auto* stall_args = new DataCrumbsArgs();
    (*stall_args)["stall_ns"] = static_cast<unsigned long long>(writer_->stall_ns());
    (*stall_args)["stall_count"] = static_cast<unsigned long long>(writer_->stall_count());
    (*stall_args)["dropped"] = static_cast<unsigned long long>(writer_->dropped());
    writer_->push_event(new datacrumbs::EventWithId(
        datacrumbs::TracePhase::METADATA, event_index.fetch_add(1), 0, 0, 0, 0, 0, stall_args));
  }
  auto writer_ = datacrumbs::Singleton<datacrumbs::ChromeWriter>::get_instance();
  if (writer_) {
    writer_->finalize();
  }
  DC_LOG_DEBUG("EventProcessor finalized");
  return 0;
}

};  // namespace datacrumbs
