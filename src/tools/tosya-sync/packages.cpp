// SPDX-License-Identifier: GPL-2.0
#include "packages.hpp"

#include "xml_abx.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace tosya_sync {
namespace {

constexpr std::uint64_t kFlagSystem = 1ull << 0;
constexpr std::size_t kMaxPackagesXmlBytes = 64u * 1024u * 1024u;

[[nodiscard]] bool parse_u32_strict(std::string_view text, std::uint32_t &out) {
  if (text.empty() || text.size() > 10)
    return false;
  std::uint64_t v = 0;
  for (char c : text) {
    if (c < '0' || c > '9')
      return false;
    v = v * 10u + static_cast<std::uint64_t>(c - '0');
  }
  if (v == 0 || v >= (1ull << 31))
    return false;
  out = static_cast<std::uint32_t>(v);
  return true;
}

[[nodiscard]] bool parse_flags_str(std::string_view text, std::uint64_t &out) {
  if (text.empty() || text.size() > 32)
    return false;
  char buf[40];
  std::memcpy(buf, text.data(), text.size());
  buf[text.size()] = '\0';
  char *end = nullptr;
  errno = 0;
  const int base =
      (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
          ? 16
          : 10;
  const long long v = std::strtoll(buf, &end, base);
  if (errno != 0 || end != buf + text.size())
    return false;
  out = static_cast<std::uint64_t>(v);
  return true;
}

[[nodiscard]] bool is_system_partition(std::string_view path) {
  static constexpr std::string_view kPrefixes[] = {
      "/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/apex/",
  };
  for (std::string_view p : kPrefixes)
    if (path.starts_with(p))
      return true;
  return false;
}

[[nodiscard]] std::string normalize_code_dir(std::string_view code_path) {
  if (code_path.empty())
    return {};
  const std::filesystem::path p(code_path);
  if (p.filename() == "base.apk")
    return p.parent_path().string();
  return std::string(code_path);
}

[[nodiscard]] std::uint64_t fnv1a_bytes(std::uint64_t h, const void *data,
                                        std::size_t len) {
  const auto *p = static_cast<const std::uint8_t *>(data);
  for (std::size_t i = 0; i < len; ++i) {
    h ^= p[i];
    h *= 0x100000001b3ull;
  }
  return h;
}

[[nodiscard]] std::uint64_t compute_digest(const PackageDb::Map &pkgs) {
  std::uint64_t h = 0xcbf29ce484222325ull;
  for (const auto &[name, info] : pkgs) {
    h = fnv1a_bytes(h, name.data(), name.size());
    const std::uint8_t sep = 0xffu;
    h = fnv1a_bytes(h, &sep, 1);
    h = fnv1a_bytes(h, &info.uid, sizeof(info.uid));
    const std::uint8_t sys = info.system ? 1u : 0u;
    h = fnv1a_bytes(h, &sys, 1);
    h = fnv1a_bytes(h, info.code_dir.data(), info.code_dir.size());
    h = fnv1a_bytes(h, &sep, 1);
  }
  return h;
}

} // namespace

std::optional<std::uint32_t> parse_user_id(std::string_view text) {
  if (text.empty() || text.size() > 10)
    return std::nullopt;
  std::uint64_t v = 0;
  for (char c : text) {
    if (c < '0' || c > '9')
      return std::nullopt;
    v = v * 10u + static_cast<std::uint64_t>(c - '0');
  }
  if (v >= (1ull << 31))
    return std::nullopt;
  return static_cast<std::uint32_t>(v);
}

PackageLoadResult PackageDb::parse_bytes(std::span<const std::uint8_t> bytes) {
  PackageLoadResult res;
  if (bytes.empty()) {
    res.error = "empty packages.xml";
    return res;
  }
  if (detect_xml_format(bytes) == XmlFormat::Unknown) {
    char msg[96];
    std::snprintf(
        msg, sizeof(msg),
        "unrecognized packages.xml header (%02x %02x %02x %02x)",
        bytes.size() > 0 ? bytes[0] : 0, bytes.size() > 1 ? bytes[1] : 0,
        bytes.size() > 2 ? bytes[2] : 0, bytes.size() > 3 ? bytes[3] : 0);
    res.error = msg;
    return res;
  }

  XmlReader reader(bytes);
  PackageDb::Map pkgs;
  std::map<std::string, std::uint32_t, std::less<>> shared_users;
  std::map<std::string, std::string, std::less<>> pending_shared;

  std::vector<std::string> stack;
  stack.reserve(16);
  std::string cur_name;
  std::string cur_shared;
  std::string cur_code_path;
  std::uint32_t cur_uid = 0;
  bool have_uid = false;
  bool have_flags = false;
  bool system_flag = false;

  for (;;) {
    const XmlEvent ev = reader.next();
    if (ev.kind == XmlEvent::Kind::Bad ||
        ev.kind == XmlEvent::Kind::EndDocument)
      break;

    if (ev.kind == XmlEvent::Kind::StartTag) {
      stack.emplace_back(ev.name);
      if (ev.name == "package" || ev.name == "shared-user") {
        cur_name.clear();
        cur_shared.clear();
        cur_code_path.clear();
        cur_uid = 0;
        have_uid = false;
        have_flags = false;
        system_flag = false;
      }
      continue;
    }

    if (ev.kind == XmlEvent::Kind::Attribute) {
      if (stack.empty())
        continue;
      const bool on_pkg = stack.back() == "package";
      const bool on_shared = stack.back() == "shared-user";
      if (!on_pkg && !on_shared)
        continue;

      if (ev.name == "name" && !ev.numeric) {
        cur_name.assign(ev.value);
      } else if (ev.name == "userId") {
        if (ev.numeric) {
          cur_uid = static_cast<std::uint32_t>(ev.number);
          have_uid = true;
        } else {
          std::uint32_t parsed = 0;
          if (parse_u32_strict(ev.value, parsed)) {
            cur_uid = parsed;
            have_uid = true;
          }
        }
      } else if (on_pkg && ev.name == "sharedUserId") {
        if (ev.numeric)
          cur_shared = std::to_string(ev.number);
        else
          cur_shared.assign(ev.value);
      } else if (on_pkg && ev.name == "codePath" && !ev.numeric) {
        cur_code_path.assign(ev.value);
      } else if (on_pkg && (ev.name == "flags" ||
                            (ev.name == "publicFlags" && !have_flags))) {
        if (ev.numeric) {
          system_flag = (ev.number & kFlagSystem) != 0;
          have_flags = true;
        } else {
          std::uint64_t f = 0;
          if (parse_flags_str(ev.value, f)) {
            system_flag = (f & kFlagSystem) != 0;
            have_flags = true;
          }
        }
      }
      continue;
    }

    if (ev.kind == XmlEvent::Kind::EndTag) {
      if (stack.empty())
        continue;
      const std::string closing = std::move(stack.back());
      stack.pop_back();
      if (closing == "shared-user" && !cur_name.empty() && have_uid) {
        shared_users.insert_or_assign(cur_name, cur_uid);
      } else if (closing == "package" && !cur_name.empty()) {
        PackageInfo info;
        info.uid = have_uid ? cur_uid : 0u;
        info.code_dir = normalize_code_dir(cur_code_path);
        info.system = have_flags ? system_flag
                                 : (!cur_code_path.empty() &&
                                    is_system_partition(cur_code_path));
        pkgs.insert_or_assign(cur_name, std::move(info));
        if (!have_uid && !cur_shared.empty())
          pending_shared.insert_or_assign(cur_name, cur_shared);
      }
    }
  }

  if (reader.failed()) {
    char msg[128];
    std::snprintf(msg, sizeof(msg),
                  "packages.xml parse failed at offset %zu (byte 0x%02x)",
                  reader.bad_offset(), reader.bad_byte());
    res.error = msg;
    return res;
  }

  for (const auto &[pkg, ref] : pending_shared) {
    std::uint32_t uid = 0;
    if (!parse_u32_strict(ref, uid)) {
      const auto it = shared_users.find(ref);
      if (it == shared_users.end())
        continue;
      uid = it->second;
    }
    if (const auto it = pkgs.find(pkg); it != pkgs.end())
      it->second.uid = uid;
  }

  if (pkgs.empty()) {
    res.error = "packages.xml contained no packages";
    return res;
  }

  res.digest = compute_digest(pkgs);
  res.packages = std::move(pkgs);
  return res;
}

PackageLoadResult PackageDb::load_file(const std::filesystem::path &path,
                                       std::vector<std::uint8_t> &scratch_buf) {
  PackageLoadResult res;
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    res.error =
        std::string("open ") + path.string() + ": " + std::strerror(errno);
    return res;
  }

  struct stat st = {};
  if (::fstat(fd, &st) != 0 || st.st_size <= 0 ||
      static_cast<std::size_t>(st.st_size) > kMaxPackagesXmlBytes) {
    const int err = errno;
    ::close(fd);
    res.error = std::string("stat/size invalid for ") + path.string() +
                (err ? (std::string(": ") + std::strerror(err)) : "");
    return res;
  }

  const auto size = static_cast<std::size_t>(st.st_size);
  scratch_buf.resize(size);
  std::size_t off = 0;
  while (off < size) {
    const ssize_t n = ::read(fd, scratch_buf.data() + off, size - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      const int err = errno;
      ::close(fd);
      res.error =
          std::string("read ") + path.string() + ": " + std::strerror(err);
      return res;
    }
    if (n == 0)
      break;
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  scratch_buf.resize(off);
  return parse_bytes(scratch_buf);
}

std::optional<std::uint32_t> PackageDb::uid_of(std::string_view pkg) const {
  const auto it = by_name_.find(pkg);
  if (it == by_name_.end() || it->second.uid == 0)
    return std::nullopt;
  return it->second.uid;
}

bool PackageDb::is_system(std::string_view pkg) const {
  const auto it = by_name_.find(pkg);
  return it != by_name_.end() && it->second.system;
}

std::optional<std::string_view>
PackageDb::code_dir_of(std::string_view pkg) const {
  const auto it = by_name_.find(pkg);
  if (it == by_name_.end() || it->second.code_dir.empty())
    return std::nullopt;
  return it->second.code_dir;
}

std::optional<std::vector<std::uint32_t>>
list_android_users(const std::filesystem::path &users_dir) {
  std::vector<std::uint32_t> users;
  std::error_code ec;
  std::filesystem::directory_iterator it(users_dir, ec);
  if (ec)
    return std::nullopt;

  for (const std::filesystem::directory_iterator end; it != end;
       it.increment(ec)) {
    if (ec)
      return std::nullopt;
    std::error_code dir_ec;
    if (!it->is_directory(dir_ec) || dir_ec)
      continue;
    if (const auto uid = parse_user_id(it->path().filename().string()))
      users.push_back(*uid);
  }
  if (users.empty())
    return std::nullopt;

  std::sort(users.begin(), users.end());
  users.erase(std::unique(users.begin(), users.end()), users.end());
  return users;
}

} // namespace tosya_sync
