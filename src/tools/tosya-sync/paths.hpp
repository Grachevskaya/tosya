// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "rules.hpp"

namespace tosya_sync {

struct DiscoveredConfig {
  std::filesystem::path config_path;
  Tool tool = Tool::HmaOss;
};

struct WatchTarget {
  std::filesystem::path dir;
  std::vector<std::string> name_patterns; // exact names or single-'*' globs
  bool is_dir_only = false;               // react only to IN_ISDIR events
  bool is_app_root = false;               // /data/app
  bool is_users_dir = false;              // /data/system/users
};

[[nodiscard]] bool leaf_matches(std::string_view name,
                                std::string_view pattern);

[[nodiscard]] std::optional<DiscoveredConfig>
discover_active_config(const std::filesystem::path &override_path = {});

[[nodiscard]] std::vector<WatchTarget>
build_watch_targets(const std::filesystem::path &override_config,
                    const std::filesystem::path &packages_xml,
                    const std::filesystem::path &users_dir,
                    const std::filesystem::path &app_root);

} // namespace tosya_sync
