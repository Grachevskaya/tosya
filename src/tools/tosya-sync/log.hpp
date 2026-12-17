// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace tosya_sync {

/*
 * Bounded rotating logger: writes timestamped lines to an optional log file
 * (rotating <path> -> <path>.1 once max_bytes is reached) and optionally
 * mirrors output to stderr/stdout.
 */
class Logger {
public:
  static constexpr std::size_t kDefaultMaxBytes = 256u * 1024u;

  Logger() = default;
  ~Logger();

  Logger(const Logger &) = delete;
  Logger &operator=(const Logger &) = delete;

  void configure(std::string log_path, bool mirror_stderr, bool verbose,
                 std::size_t max_bytes = kDefaultMaxBytes);

  void info(std::string_view msg);
  void warn(std::string_view msg);
  void error(std::string_view msg);
  void debug(std::string_view msg);

  [[nodiscard]] bool verbose() const { return verbose_; }

private:
  void write_line(std::string_view level, std::string_view msg);
  void ensure_open();
  void rotate_if_needed(std::size_t incoming);

  std::string path_;
  int fd_ = -1;
  std::size_t written_ = 0;
  std::size_t max_bytes_ = kDefaultMaxBytes;
  bool mirror_stderr_ = true;
  bool verbose_ = false;
};

} // namespace tosya_sync
