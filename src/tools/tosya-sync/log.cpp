// SPDX-License-Identifier: GPL-2.0
#include "log.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace tosya_sync {
namespace {

void write_all(int fd, const char *data, std::size_t len) {
  while (len > 0) {
    const ssize_t n = ::write(fd, data, len);
    if (n <= 0)
      break;
    data += n;
    len -= static_cast<std::size_t>(n);
  }
}

} // namespace

Logger::~Logger() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

void Logger::configure(std::string log_path, bool mirror_stderr, bool verbose,
                       std::size_t max_bytes) {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  path_ = std::move(log_path);
  mirror_stderr_ = mirror_stderr;
  verbose_ = verbose;
  max_bytes_ = max_bytes > 0 ? max_bytes : kDefaultMaxBytes;
  written_ = 0;
}

void Logger::ensure_open() {
  if (path_.empty() || fd_ >= 0)
    return;
  fd_ = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd_ < 0)
    return;
  struct stat st = {};
  if (::fstat(fd_, &st) == 0 && st.st_size > 0)
    written_ = static_cast<std::size_t>(st.st_size);
  else
    written_ = 0;
}

void Logger::rotate_if_needed(std::size_t incoming) {
  if (path_.empty())
    return;
  ensure_open();
  if (fd_ < 0)
    return;
  if (written_ + incoming <= max_bytes_)
    return;

  ::close(fd_);
  fd_ = -1;
  const std::string rotated = path_ + ".1";
  (void)::rename(path_.c_str(), rotated.c_str());
  fd_ = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  written_ = 0;
}

void Logger::write_line(std::string_view level, std::string_view msg) {
  std::time_t now = std::time(nullptr);
  std::tm tm_buf{};
  ::localtime_r(&now, &tm_buf);

  char head[64];
  const int n = std::snprintf(
      head, sizeof(head), "[tosya-sync %02d-%02d %02d:%02d:%02d %.*s] ",
      tm_buf.tm_mon + 1, tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min,
      tm_buf.tm_sec, static_cast<int>(level.size()), level.data());
  if (n <= 0)
    return;

  std::string line;
  line.reserve(static_cast<std::size_t>(n) + msg.size() + 1);
  line.append(head, static_cast<std::size_t>(n));
  line.append(msg);
  line.push_back('\n');

  if (!path_.empty()) {
    rotate_if_needed(line.size());
    if (fd_ >= 0) {
      write_all(fd_, line.data(), line.size());
      written_ += line.size();
    }
  }
  if (mirror_stderr_)
    write_all(STDERR_FILENO, line.data(), line.size());
}

void Logger::info(std::string_view msg) { write_line("I", msg); }
void Logger::warn(std::string_view msg) { write_line("W", msg); }
void Logger::error(std::string_view msg) { write_line("E", msg); }

void Logger::debug(std::string_view msg) {
  if (verbose_)
    write_line("D", msg);
}

} // namespace tosya_sync
