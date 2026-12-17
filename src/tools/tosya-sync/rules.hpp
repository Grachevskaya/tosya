// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "json.hpp"
#include "packages.hpp"

namespace tosya_sync {

enum class Tool {
  HmaOss,
  Hma,
};

[[nodiscard]] std::string_view tool_name(Tool tool);

struct PolicyPair {
  std::uint32_t caller = 0;
  std::uint32_t target = 0;

  [[nodiscard]] bool operator==(const PolicyPair &o) const = default;
  [[nodiscard]] bool operator<(const PolicyPair &o) const {
    return caller != o.caller ? caller < o.caller : target < o.target;
  }
};

struct HiddenName {
  std::uint32_t caller = 0;
  std::string name;

  [[nodiscard]] bool operator==(const HiddenName &o) const = default;
  [[nodiscard]] bool operator<(const HiddenName &o) const {
    return caller != o.caller ? caller < o.caller : name < o.name;
  }
};

struct PresetCache {
  std::map<std::string, std::set<std::string, std::less<>>, std::less<>>
      presets;
  std::set<std::string, std::less<>> gms_connected;
  std::string source_path;
};

struct ExpandedPolicy {
  std::vector<PolicyPair> uid_pairs;
  std::vector<HiddenName> dir_names;
  std::size_t active_callers = 0;
  std::vector<std::string> missing_presets;
};

struct Decision {
  bool hidden = false;
  std::string reason;
};

[[nodiscard]] bool is_valid_package_name(std::string_view name);

[[nodiscard]] Tool detect_config_tool(const JsonValue &root,
                                      const std::filesystem::path &path);

[[nodiscard]] PresetCache
load_preset_cache(const std::filesystem::path &config_path,
                  std::string *warn_out = nullptr);

class RuleSet {
public:
  RuleSet(Tool tool, JsonValue config, PresetCache cache);

  [[nodiscard]] Tool tool() const { return tool_; }
  [[nodiscard]] const PresetCache &preset_cache() const { return cache_; }

  [[nodiscard]] Decision evaluate(std::string_view caller,
                                  std::string_view target,
                                  bool target_is_system) const;

  [[nodiscard]] bool hides(std::string_view caller, std::string_view target,
                           bool target_is_system) const {
    return evaluate(caller, target, target_is_system).hidden;
  }

  [[nodiscard]] ExpandedPolicy
  expand(const PackageDb &db, std::span<const std::uint32_t> users) const;

  [[nodiscard]] std::vector<std::string> presets_in_use() const;

private:
  [[nodiscard]] const JsonValue *caller_entry(std::string_view caller) const;
  [[nodiscard]] const JsonValue *template_entry(std::string_view name) const;
  [[nodiscard]] static bool array_contains(const JsonArray *arr,
                                           std::string_view target);

  [[nodiscard]] Decision evaluate_hma(std::string_view caller,
                                      std::string_view target,
                                      bool target_is_system) const;
  [[nodiscard]] Decision evaluate_hma_oss(std::string_view caller,
                                          std::string_view target,
                                          bool target_is_system) const;
  [[nodiscard]] bool gms_ignored(std::string_view caller,
                                 std::string_view target) const;

  Tool tool_;
  JsonValue config_;
  PresetCache cache_;
  const JsonObject *scope_ = nullptr;
  const JsonObject *templates_ = nullptr;
  std::set<std::string, std::less<>> ignored_for_presets_;
};

} // namespace tosya_sync
