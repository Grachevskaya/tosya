// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tosya_sync {

inline constexpr std::uint32_t kFirstAppUid = 10000u;
inline constexpr std::uint32_t kAppUidSpan = 10000u;
inline constexpr std::uint32_t kUserUidSpan = 100000u;
inline constexpr const char *kDefaultPackagesXml = "/data/system/packages.xml";
inline constexpr const char *kDefaultUsersDir = "/data/system/users";

struct PackageInfo {
  std::uint32_t uid = 0;
  bool system = false;
  std::string code_dir;
};

struct PackageLoadResult {
  std::optional<std::map<std::string, PackageInfo, std::less<>>> packages;
  std::uint64_t digest = 0;
  std::string error;
};

class PackageDb {
public:
  using Map = std::map<std::string, PackageInfo, std::less<>>;

  [[nodiscard]] static PackageLoadResult
  parse_bytes(std::span<const std::uint8_t> bytes);

  [[nodiscard]] static PackageLoadResult
  load_file(const std::filesystem::path &path,
            std::vector<std::uint8_t> &scratch_buf);

  void reset(Map packages, std::uint64_t digest) {
    by_name_ = std::move(packages);
    digest_ = digest;
  }

  [[nodiscard]] const Map &by_name() const { return by_name_; }
  [[nodiscard]] std::uint64_t digest() const { return digest_; }
  [[nodiscard]] bool empty() const { return by_name_.empty(); }

  [[nodiscard]] std::optional<std::uint32_t> uid_of(std::string_view pkg) const;
  [[nodiscard]] bool is_system(std::string_view pkg) const;
  [[nodiscard]] std::optional<std::string_view>
  code_dir_of(std::string_view pkg) const;

private:
  Map by_name_;
  std::uint64_t digest_ = 0;
};

[[nodiscard]] std::optional<std::uint32_t> parse_user_id(std::string_view text);
[[nodiscard]] std::optional<std::vector<std::uint32_t>>
list_android_users(const std::filesystem::path &users_dir = kDefaultUsersDir);

} // namespace tosya_sync
