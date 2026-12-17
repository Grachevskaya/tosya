// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "log.hpp"
#include "netlink.hpp"
#include "packages.hpp"
#include "rules.hpp"

namespace tosya_sync {

struct SyncOptions {
  std::filesystem::path config_override;
  std::filesystem::path packages_xml = kDefaultPackagesXml;
  std::filesystem::path users_dir = kDefaultUsersDir;
  std::filesystem::path app_root = "/data/app";
  std::filesystem::path state_dir = "/data/adb/modules/tosya/state";
  std::filesystem::path log_path;
  std::filesystem::path status_prop_path;
  bool once = false;
  bool quiet = false;
  bool verbose = false;
};

struct FileStamp {
  std::int64_t mtime_sec = 0;
  std::int64_t mtime_nsec = 0;
  std::uint64_t size = 0;
  std::uint64_t ino = 0;

  [[nodiscard]] bool operator==(const FileStamp &o) const = default;
};

class Syncer {
public:
  Syncer(SyncOptions opts, TosyaTransport &transport, Logger &log);
  ~Syncer();

  Syncer(const Syncer &) = delete;
  Syncer &operator=(const Syncer &) = delete;

  [[nodiscard]] bool acquire_instance_lock();
  [[nodiscard]] bool sync_now(std::string_view reason,
                              bool force_refresh = false);
  [[nodiscard]] bool handle_app_dirs(const std::vector<std::string> &dirs);
  [[nodiscard]] int run_once();
  [[nodiscard]] int run_daemon();

  [[nodiscard]] int cmd_explain(std::string_view caller,
                                std::string_view target);
  [[nodiscard]] int cmd_list(std::string_view caller);
  [[nodiscard]] int cmd_status();

private:
  using ApkId = std::pair<std::uint32_t, std::uint64_t>;
  enum class ApkPhase { Confirmed, Adding, Dropping };
  struct PublishedApk {
    ApkEntry entry;
    ApkPhase phase = ApkPhase::Adding;
  };

  [[nodiscard]] bool ensure_token(const std::optional<kaux_status> &st);
  [[nodiscard]] std::optional<std::array<std::uint32_t, 4>>
  load_or_create_token();

  [[nodiscard]] bool refresh_packages(bool &changed_out);
  [[nodiscard]] std::optional<RuleSet>
  load_rules_if_changed(const std::filesystem::path &cfg_path, Tool hint,
                        bool &changed_out);
  [[nodiscard]] bool sync_apks();
  void write_lock_state();
  void update_status_prop(const std::string &desc);
  [[nodiscard]] std::string format_active_summary(const kaux_status &st) const;

  SyncOptions opts_;
  TosyaTransport &transport_;
  Logger &log_;
  int lock_fd_ = -1;
  std::uint64_t manual_seq_ = 0;

  std::vector<std::uint8_t> xml_buf_;
  PackageDb pkg_db_;
  std::optional<FileStamp> pkg_stamp_;
  std::uint64_t pkg_digest_ = 0;

  std::filesystem::path last_cfg_path_;
  std::optional<FileStamp> cfg_stamp_;
  std::optional<FileStamp> cache_stamp_;
  std::uint64_t cfg_hash_ = 0;
  std::uint64_t cache_hash_ = 0;
  std::optional<RuleSet> cached_rules_;
  std::vector<std::uint32_t> last_users_;

  std::array<std::uint32_t, 4> local_token_{};
  bool have_local_token_ = false;
  bool token_pushed_ = false;

  bool policy_pushed_ = false;
  bool names_pushed_ = false;
  bool apks_synced_ = false;
  bool apk_retry_pending_ = false;
  bool warned_no_config_ = false;
  bool warned_no_users_ = false;
  bool warned_unreachable_ = false;
  std::set<std::string, std::less<>> warned_missing_presets_;

  std::vector<PolicyPair> pushed_pairs_;
  std::vector<HiddenName> pushed_names_;
  std::size_t active_callers_ = 0;

  std::map<std::string, std::uint32_t, std::less<>> caller_uids_;
  std::map<std::string, std::string, std::less<>> early_code_dirs_;
  std::map<ApkId, PublishedApk> published_apks_;

  std::string last_prop_desc_;
};

} // namespace tosya_sync
