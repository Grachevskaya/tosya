// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

#include "kaux.h"
#include "rules.hpp"

namespace tosya_sync {

struct ApkEntry {
  std::uint32_t op = KAUX_OP_ADD;
  std::uint32_t uid = 0;
  std::uint32_t dev = 0;
  std::uint64_t ino = 0;
  std::string path;
};

class TosyaTransport {
public:
  virtual ~TosyaTransport() = default;

  [[nodiscard]] virtual bool ping() = 0;
  [[nodiscard]] virtual std::optional<kaux_status> status() = 0;
  [[nodiscard]] virtual bool refresh() = 0;
  [[nodiscard]] virtual bool
  push_token(const std::array<std::uint32_t, 4> &token) = 0;
  [[nodiscard]] virtual bool push_policy(std::span<const PolicyPair> pairs,
                                         bool defer_dir) = 0;
  [[nodiscard]] virtual bool push_names(std::span<const HiddenName> names) = 0;
  [[nodiscard]] virtual bool push_apks(std::span<const ApkEntry> entries) = 0;
  [[nodiscard]] virtual int last_errno() const = 0;
};

class NetlinkClient final : public TosyaTransport {
public:
  static constexpr std::size_t kMaxPairs = 65536u;
  static constexpr std::size_t kMaxApks = 65536u;
  static constexpr std::size_t kMaxBatchPayload = 28672u;

  NetlinkClient() = default;
  ~NetlinkClient() override;

  NetlinkClient(const NetlinkClient &) = delete;
  NetlinkClient &operator=(const NetlinkClient &) = delete;

  [[nodiscard]] bool ping() override;
  [[nodiscard]] std::optional<kaux_status> status() override;
  [[nodiscard]] bool refresh() override;
  [[nodiscard]] bool
  push_token(const std::array<std::uint32_t, 4> &token) override;
  [[nodiscard]] bool push_policy(std::span<const PolicyPair> pairs,
                                 bool defer_dir) override;
  [[nodiscard]] bool push_names(std::span<const HiddenName> names) override;
  [[nodiscard]] bool push_apks(std::span<const ApkEntry> entries) override;
  [[nodiscard]] int last_errno() const override { return last_err_; }

private:
  void close_socket();
  [[nodiscard]] bool ensure_connected();
  [[nodiscard]] bool send_cmd_ack(std::uint8_t cmd, const void *blob,
                                  std::size_t blob_len);
  [[nodiscard]] bool send_begin(std::uint32_t kind);
  [[nodiscard]] bool send_end(std::uint32_t flags = 0u);

  int fd_ = -1;
  std::uint16_t family_id_ = 0;
  std::uint32_t seq_ = 1;
  int last_err_ = 0;
};

} // namespace tosya_sync
