// SPDX-License-Identifier: GPL-2.0
#include "rules.hpp"

#include "oss_presets.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace tosya_sync {
namespace {

constexpr std::size_t kMaxNameLen = 255u;
constexpr std::size_t kMaxJsonFileBytes = 16u * 1024u * 1024u;

constexpr std::string_view kPresetCacheNew = "preset_cache_v2.json";
constexpr std::string_view kPresetCacheOld = "preset_cache.json";

constexpr std::array kHmaKnownPackages{
    std::string_view{"android"},
    std::string_view{"com.android.shell"},
    std::string_view{"com.android.systemui"},
    std::string_view{"com.android.permissioncontroller"},
    std::string_view{"com.android.providers.downloads"},
    std::string_view{"com.android.providers.downloads.ui"},
    std::string_view{"com.android.providers.media"},
    std::string_view{"com.android.providers.media.module"},
    std::string_view{"com.android.providers.settings"},
    std::string_view{"com.google.android.webview"},
    std::string_view{"com.google.android.providers.media.module"},
};

constexpr std::string_view kHmaOssManager = "org.frknkrc44.hma_oss";
constexpr std::string_view kHmaOssGms = "com.google.android.gms";
constexpr std::string_view kHmaOssVending = "com.android.vending";

constexpr std::array kHmaOssGmsCallers{
    std::string_view{"com.google.android.gms"},
    std::string_view{"com.google.android.gsf"},
};

constexpr std::array kHmaOssReservedPackages{
    std::string_view{"android"},
    std::string_view{"android.media"},
    std::string_view{"android.uid.system"},
    std::string_view{"android.uid.shell"},
    std::string_view{"android.uid.systemui"},
    std::string_view{"com.android.permissioncontroller"},
    std::string_view{"com.android.providers.downloads"},
    std::string_view{"com.android.providers.downloads.ui"},
    std::string_view{"com.android.providers.media"},
    std::string_view{"com.android.providers.media.module"},
    std::string_view{"com.android.providers.settings"},
    std::string_view{"com.google.android.providers.media.module"},
    std::string_view{"com.google.android.permissioncontroller"},
    std::string_view{"com.miui.securitycenter"},
};

template <std::size_t N>
[[nodiscard]] bool array_has(const std::array<std::string_view, N> &arr,
                             std::string_view val) {
  return std::find(arr.begin(), arr.end(), val) != arr.end();
}

[[nodiscard]] bool static_preset_contains(std::string_view preset,
                                          std::string_view target) {
  for (const auto &entry : oss_presets::kStatic) {
    if (entry.name != preset)
      continue;
    for (std::size_t i = 0; i < entry.count; ++i)
      if (entry.packages[i] == target)
        return true;
  }
  return false;
}

[[nodiscard]] bool read_small_file(const std::filesystem::path &path,
                                   std::string &out) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return false;
  struct stat st = {};
  if (::fstat(fd, &st) != 0 || st.st_size < 0 ||
      static_cast<std::size_t>(st.st_size) > kMaxJsonFileBytes) {
    ::close(fd);
    return false;
  }
  out.resize(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      ::close(fd);
      out.clear();
      return false;
    }
    if (n == 0)
      break;
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  out.resize(off);
  return true;
}

} // namespace

std::string_view tool_name(Tool tool) {
  return tool == Tool::HmaOss ? "hma-oss" : "hma";
}

bool is_valid_package_name(std::string_view name) {
  if (name.empty() || name.size() > kMaxNameLen)
    return false;
  bool front = true;
  for (char raw : name) {
    const auto c = static_cast<unsigned char>(raw);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
      front = false;
      continue;
    }
    if (!front && ((c >= '0' && c <= '9') || c == '_'))
      continue;
    if (!front && c == '.') {
      front = true;
      continue;
    }
    return false;
  }
  return !front;
}

Tool detect_config_tool(const JsonValue &root,
                        const std::filesystem::path &path) {
  if (root.find("ignoredPackagesForPresets") != nullptr ||
      root.find("defaultConfig") != nullptr ||
      root.find("settingsTemplates") != nullptr ||
      root.find("altAppDataIsolation") != nullptr ||
      root.find("disabledHooks") != nullptr)
    return Tool::HmaOss;
  if (const auto *scope = root.get_object("scope")) {
    for (const auto &[_, entry] : *scope) {
      if (entry.find("applyPresets") != nullptr ||
          entry.find("extraOppositeAppList") != nullptr)
        return Tool::HmaOss;
    }
  }
  const std::string parent = path.parent_path().filename().string();
  if (parent.starts_with("hide_my_applist_"))
    return Tool::HmaOss;
  return Tool::Hma;
}

PresetCache load_preset_cache(const std::filesystem::path &config_path,
                              std::string *warn_out) {
  PresetCache out;
  const auto dir = config_path.parent_path();
  const std::filesystem::path candidates[] = {
      dir / kPresetCacheNew,
      dir / kPresetCacheOld,
  };

  std::string raw;
  for (const auto &cand : candidates) {
    if (!read_small_file(cand, raw) || raw.empty())
      continue;
    auto parsed = parse_json(raw);
    if (!parsed.value || !parsed.value->is_object()) {
      if (warn_out)
        *warn_out = "cannot parse " + cand.string() + ": " + parsed.error;
      continue;
    }
    if (const auto *cache_obj = parsed.value->get_object("cache")) {
      for (const auto &[preset_name, list_val] : *cache_obj) {
        const auto *arr = list_val.as_array();
        if (!arr)
          continue;
        auto &set = out.presets[preset_name];
        for (const auto &item : *arr) {
          if (const auto *s = item.as_string())
            set.insert(*s);
        }
      }
    }
    if (const auto *risky = parsed.value->get_array("riskyPackageCache")) {
      for (const auto &item : *risky) {
        if (const auto *s = item.as_string())
          out.gms_connected.insert(*s);
      }
    }
    out.source_path = cand.string();
    break;
  }
  return out;
}

RuleSet::RuleSet(Tool tool, JsonValue config, PresetCache cache)
    : tool_(tool), config_(std::move(config)), cache_(std::move(cache)) {
  scope_ = config_.get_object("scope");
  templates_ = config_.get_object("templates");
  if (const auto *ignored = config_.get_array("ignoredPackagesForPresets")) {
    for (const auto &item : *ignored) {
      if (const auto *s = item.as_string())
        ignored_for_presets_.insert(*s);
    }
  }
}

const JsonValue *RuleSet::caller_entry(std::string_view caller) const {
  if (!scope_)
    return nullptr;
  const auto it = scope_->find(caller);
  return it == scope_->end() ? nullptr : &it->second;
}

const JsonValue *RuleSet::template_entry(std::string_view name) const {
  if (!templates_)
    return nullptr;
  const auto it = templates_->find(name);
  return it == templates_->end() ? nullptr : &it->second;
}

bool RuleSet::array_contains(const JsonArray *arr, std::string_view target) {
  if (!arr)
    return false;
  for (const auto &item : *arr) {
    const auto *s = item.as_string();
    if (s && *s == target)
      return true;
  }
  return false;
}

bool RuleSet::gms_ignored(std::string_view caller,
                          std::string_view target) const {
  return array_has(kHmaOssGmsCallers, caller) &&
         cache_.gms_connected.contains(target);
}

Decision RuleSet::evaluate_hma(std::string_view caller, std::string_view target,
                               bool target_is_system) const {
  if (caller == target)
    return {false, "self"};
  if (array_has(kHmaKnownPackages, caller))
    return {false, "caller_known"};
  const JsonValue *entry = caller_entry(caller);
  if (!entry || !entry->is_object())
    return {false, "not_in_scope"};

  const bool whitelist = entry->get_bool("useWhitelist", false);
  const bool known = array_has(kHmaKnownPackages, target);
  if (!whitelist && known)
    return {false, "target_known"};
  if (whitelist && entry->get_bool("excludeSystemApps", false) &&
      target_is_system)
    return {false, "whitelist_exclude_system"};

  if (array_contains(entry->get_array("extraAppList"), target))
    return {!whitelist, "extraAppList"};

  if (const auto *applied = entry->get_array("applyTemplates")) {
    for (const auto &name_val : *applied) {
      const auto *tname = name_val.as_string();
      if (!tname)
        continue;
      const JsonValue *tpl = template_entry(*tname);
      if (!tpl)
        continue;
      if (array_contains(tpl->get_array("appList"), target))
        return {!whitelist, "template:" + *tname};
    }
  }

  if (whitelist && known)
    return {false, "whitelist_known"};
  return {whitelist, whitelist ? "whitelist_default" : "blacklist_default"};
}

Decision RuleSet::evaluate_hma_oss(std::string_view caller,
                                   std::string_view target,
                                   bool target_is_system) const {
  if (caller == kHmaOssManager)
    return {false, "manager"};
  if (caller == target)
    return {false, "self"};
  if (array_has(kHmaOssReservedPackages, caller) ||
      array_has(kHmaOssReservedPackages, target))
    return {false, "reserved"};

  const JsonValue *entry = caller_entry(caller);
  if (!entry || !entry->is_object())
    return {false, "not_in_scope"};

  const bool whitelist = entry->get_bool("useWhitelist", false);

  if (array_contains(entry->get_array("extraAppList"), target))
    return {!whitelist, "extraAppList"};
  if (array_contains(entry->get_array("extraOppositeAppList"), target))
    return {whitelist, "extraOppositeAppList"};

  if (const auto *applied = entry->get_array("applyTemplates")) {
    for (const auto &name_val : *applied) {
      const auto *tname = name_val.as_string();
      if (!tname)
        continue;
      const JsonValue *tpl = template_entry(*tname);
      if (!tpl)
        continue;
      if (array_contains(tpl->get_array("appList"), target)) {
        if (gms_ignored(caller, target))
          return {false, "gms_ignored_template:" + *tname};
        return {!whitelist, "template:" + *tname};
      }
    }
  }

  if (!ignored_for_presets_.contains(target)) {
    if (const auto *applied = entry->get_array("applyPresets")) {
      for (const auto &name_val : *applied) {
        const auto *pname = name_val.as_string();
        if (!pname)
          continue;
        const auto it = cache_.presets.find(*pname);
        const bool hit =
            (it != cache_.presets.end() && it->second.contains(target)) ||
            static_preset_contains(*pname, target);
        if (hit) {
          const std::string_view eff_caller =
              (caller == kHmaOssVending) ? kHmaOssGms : caller;
          if (gms_ignored(eff_caller, target))
            return {false, "gms_ignored_preset:" + *pname};
          return {true, "preset:" + *pname};
        }
      }
    }
  }

  if (whitelist && entry->get_bool("excludeSystemApps", false) &&
      target_is_system)
    return {false, "whitelist_exclude_system"};
  return {whitelist, whitelist ? "whitelist_default" : "blacklist_default"};
}

Decision RuleSet::evaluate(std::string_view caller, std::string_view target,
                           bool target_is_system) const {
  return tool_ == Tool::HmaOss
             ? evaluate_hma_oss(caller, target, target_is_system)
             : evaluate_hma(caller, target, target_is_system);
}

std::vector<std::string> RuleSet::presets_in_use() const {
  std::vector<std::string> out;
  if (!scope_ || tool_ != Tool::HmaOss)
    return out;
  for (const auto &[_, entry] : *scope_) {
    const auto *applied = entry.get_array("applyPresets");
    if (!applied)
      continue;
    for (const auto &item : *applied) {
      const auto *s = item.as_string();
      if (s && std::find(out.begin(), out.end(), *s) == out.end())
        out.push_back(*s);
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

ExpandedPolicy RuleSet::expand(const PackageDb &db,
                               std::span<const std::uint32_t> users) const {
  ExpandedPolicy out;
  if (!scope_)
    return out;

  if (tool_ == Tool::HmaOss) {
    for (const auto &pname : presets_in_use()) {
      if (!cache_.presets.contains(pname))
        out.missing_presets.push_back(pname);
    }
  }

  for (const auto &[caller_pkg, _] : *scope_) {
    const auto caller_uid_opt = db.uid_of(caller_pkg);
    if (!caller_uid_opt)
      continue;
    const std::uint32_t caller_app = *caller_uid_opt % kUserUidSpan;
    if (caller_app < kFirstAppUid || caller_app >= kFirstAppUid + kAppUidSpan)
      continue;

    bool any_for_caller = false;
    for (const auto &[target_pkg, target_info] : db.by_name()) {
      if (target_pkg == caller_pkg)
        continue;
      if (!hides(caller_pkg, target_pkg, target_info.system))
        continue;
      any_for_caller = true;

      if (is_valid_package_name(target_pkg)) {
        out.dir_names.push_back(
            HiddenName{.caller = caller_app, .name = target_pkg});
      }

      const std::uint32_t target_app = target_info.uid % kUserUidSpan;
      if (target_app >= kFirstAppUid &&
          target_app < kFirstAppUid + kAppUidSpan) {
        if (users.empty()) {
          out.uid_pairs.push_back(
              PolicyPair{.caller = caller_app, .target = target_app});
        } else {
          for (const std::uint32_t u : users) {
            out.uid_pairs.push_back(PolicyPair{
                .caller = caller_app,
                .target = u * kUserUidSpan + target_app,
            });
          }
        }
      }
    }
    if (any_for_caller)
      ++out.active_callers;
  }

  std::sort(out.uid_pairs.begin(), out.uid_pairs.end());
  out.uid_pairs.erase(std::unique(out.uid_pairs.begin(), out.uid_pairs.end()),
                      out.uid_pairs.end());

  std::sort(out.dir_names.begin(), out.dir_names.end());
  out.dir_names.erase(std::unique(out.dir_names.begin(), out.dir_names.end()),
                      out.dir_names.end());
  return out;
}

} // namespace tosya_sync
