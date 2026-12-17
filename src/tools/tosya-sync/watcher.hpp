// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "log.hpp"
#include "paths.hpp"

namespace tosya_sync {

struct WatchEvent {
  enum class Kind {
    ConfigOrPackages,
    UsersChanged,
    AppDirsChanged,
    CeUnlocked,
    Retry,
    ManualSync,
    Shutdown,
  };

  Kind kind = Kind::Retry;
  std::vector<std::string> app_dirs;
};

/*
 * Event-driven zero-idle-wakeup watcher:
 * - Blocks indefinitely in poll(-1) once CE storage is unlocked and no retry
 *   timer is armed.
 * - Filters /data/system/users strictly to numeric user subdirectories
 * (ignoring noisy 0.xml / userlist.xml writes).
 * - Coalesces burst writes with a 300 ms debounce (2 s max ceiling).
 */
class Watcher {
public:
  static constexpr auto kDebounce = std::chrono::milliseconds{300};
  static constexpr auto kDebounceMax = std::chrono::seconds{2};

  Watcher() = default;
  ~Watcher();

  Watcher(const Watcher &) = delete;
  Watcher &operator=(const Watcher &) = delete;

  [[nodiscard]] bool open(const std::filesystem::path &override_config,
                          const std::filesystem::path &packages_xml,
                          const std::filesystem::path &users_dir,
                          const std::filesystem::path &app_root, Logger &log);

  void refresh_watches();
  void arm_retry();
  void clear_retry();

  [[nodiscard]] std::optional<WatchEvent> wait();
  [[nodiscard]] bool ce_unlocked() const { return ce_unlocked_; }

private:
  struct ActiveWatch {
    int wd = -1;
    WatchTarget target;
  };

  void close_fds();
  void arm_debounce();
  void arm_ce_timer(int seconds);
  void drain_inotify(bool &config_dirty, bool &users_dirty, bool &rearm);

  int inotify_fd_ = -1;
  int debounce_fd_ = -1;
  int retry_fd_ = -1;
  int ce_fd_ = -1;
  int sig_fd_ = -1;

  std::filesystem::path override_config_;
  std::filesystem::path packages_xml_;
  std::filesystem::path users_dir_;
  std::filesystem::path app_root_;
  Logger *log_ = nullptr;

  std::vector<ActiveWatch> watches_;
  std::vector<std::string> pending_app_dirs_;
  std::optional<std::chrono::steady_clock::time_point> burst_start_;

  bool ce_unlocked_ = false;
  int ce_backoff_sec_ = 1;
  int retry_backoff_sec_ = 2;
};

} // namespace tosya_sync
