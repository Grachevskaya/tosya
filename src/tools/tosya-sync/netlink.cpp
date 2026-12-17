// SPDX-License-Identifier: GPL-2.0
#include "netlink.hpp"

#include <cerrno>
#include <cstring>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

namespace tosya_sync {
namespace {

constexpr int kRecvTimeoutSec = 3;

[[nodiscard]] bool send_all_nl(int fd, const void *buf, std::size_t len,
                               int &err_out) {
  for (;;) {
    const ssize_t n = ::send(fd, buf, len, 0);
    if (n >= 0 && static_cast<std::size_t>(n) == len)
      return true;
    if (n < 0 && errno == EINTR)
      continue;
    err_out = n < 0 ? errno : EIO;
    return false;
  }
}

[[nodiscard]] ssize_t recv_nl_seq(int fd, void *buf, std::size_t cap,
                                  std::uint32_t want_seq, int &err_out) {
  for (int tries = 0; tries < 8; ++tries) {
    const ssize_t n = ::recv(fd, buf, cap, 0);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      err_out = errno;
      return -1;
    }
    if (static_cast<std::size_t>(n) < NLMSG_HDRLEN) {
      err_out = EIO;
      return -1;
    }
    const auto *nlh = static_cast<const nlmsghdr *>(buf);
    if (nlh->nlmsg_seq == want_seq)
      return n;
  }
  err_out = EPROTO;
  return -1;
}

} // namespace

NetlinkClient::~NetlinkClient() { close_socket(); }

void NetlinkClient::close_socket() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  family_id_ = 0;
}

bool NetlinkClient::ensure_connected() {
  if (fd_ >= 0 && family_id_ != 0)
    return true;
  close_socket();

  fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (fd_ < 0) {
    last_err_ = errno;
    return false;
  }

  sockaddr_nl sa{};
  sa.nl_family = AF_NETLINK;
  if (::bind(fd_, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) < 0) {
    last_err_ = errno;
    close_socket();
    return false;
  }

  timeval tv{};
  tv.tv_sec = kRecvTimeoutSec;
  (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  std::vector<std::uint8_t> buf(4096, 0);
  auto *nlh = reinterpret_cast<nlmsghdr *>(buf.data());
  auto *gh = reinterpret_cast<genlmsghdr *>(NLMSG_DATA(nlh));
  const std::uint32_t seq = seq_++;

  nlh->nlmsg_type = GENL_ID_CTRL;
  nlh->nlmsg_flags = NLM_F_REQUEST;
  nlh->nlmsg_seq = seq;
  gh->cmd = CTRL_CMD_GETFAMILY;
  gh->version = 1;

  const char fam[] = KAUX_FAMILY_NAME;
  std::size_t total = NLMSG_HDRLEN + GENL_HDRLEN;
  auto *attr = reinterpret_cast<nlattr *>(buf.data() + total);
  attr->nla_type = CTRL_ATTR_FAMILY_NAME;
  attr->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + sizeof(fam));
  std::memcpy(buf.data() + total + NLA_HDRLEN, fam, sizeof(fam));
  total += NLA_ALIGN(attr->nla_len);
  nlh->nlmsg_len = static_cast<std::uint32_t>(total);

  if (!send_all_nl(fd_, buf.data(), total, last_err_)) {
    close_socket();
    return false;
  }

  const ssize_t n = recv_nl_seq(fd_, buf.data(), buf.size(), seq, last_err_);
  if (n < 0) {
    close_socket();
    return false;
  }
  if (nlh->nlmsg_type == NLMSG_ERROR) {
    const auto *err = reinterpret_cast<const nlmsgerr *>(NLMSG_DATA(nlh));
    last_err_ = err->error < 0 ? -err->error : ENOENT;
    close_socket();
    return false;
  }

  const auto *rg = reinterpret_cast<const genlmsghdr *>(NLMSG_DATA(nlh));
  int left = static_cast<int>(nlh->nlmsg_len) - NLMSG_HDRLEN - GENL_HDRLEN;
  const auto *ra = reinterpret_cast<const nlattr *>(
      reinterpret_cast<const std::uint8_t *>(rg) + GENL_HDRLEN);

  while (left >= NLA_HDRLEN && ra->nla_len >= NLA_HDRLEN &&
         ra->nla_len <= static_cast<std::uint16_t>(left)) {
    if ((ra->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
        ra->nla_len >= NLA_HDRLEN + sizeof(std::uint16_t)) {
      std::uint16_t id = 0;
      std::memcpy(&id, reinterpret_cast<const std::uint8_t *>(ra) + NLA_HDRLEN,
                  sizeof(id));
      if (id != 0) {
        family_id_ = id;
        last_err_ = 0;
        return true;
      }
    }
    const int step = static_cast<int>(NLA_ALIGN(ra->nla_len));
    left -= step;
    ra = reinterpret_cast<const nlattr *>(
        reinterpret_cast<const std::uint8_t *>(ra) + step);
  }

  last_err_ = ENOENT;
  close_socket();
  return false;
}

bool NetlinkClient::send_cmd_ack(std::uint8_t cmd, const void *blob,
                                 std::size_t blob_len) {
  if (!ensure_connected())
    return false;
  if (blob_len > kMaxBatchPayload) {
    last_err_ = E2BIG;
    return false;
  }

  std::vector<std::uint8_t> buf(
      NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN + NLA_ALIGN(blob_len) + 64, 0);
  auto *nlh = reinterpret_cast<nlmsghdr *>(buf.data());
  auto *gh = reinterpret_cast<genlmsghdr *>(NLMSG_DATA(nlh));
  const std::uint32_t seq = seq_++;

  nlh->nlmsg_type = family_id_;
  nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nlh->nlmsg_seq = seq;
  gh->cmd = cmd;
  gh->version = KAUX_FAMILY_VERSION;

  std::size_t total = NLMSG_HDRLEN + GENL_HDRLEN;
  if (blob != nullptr && blob_len > 0) {
    auto *attr = reinterpret_cast<nlattr *>(buf.data() + total);
    attr->nla_type = KAUX_ATTR_BLOB;
    attr->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + blob_len);
    std::memcpy(buf.data() + total + NLA_HDRLEN, blob, blob_len);
    total += NLA_ALIGN(attr->nla_len);
  }
  nlh->nlmsg_len = static_cast<std::uint32_t>(total);

  if (!send_all_nl(fd_, buf.data(), total, last_err_)) {
    close_socket();
    return false;
  }

  std::uint8_t rep[512];
  const ssize_t n = recv_nl_seq(fd_, rep, sizeof(rep), seq, last_err_);
  if (n < 0) {
    close_socket();
    return false;
  }

  const auto *rh = reinterpret_cast<const nlmsghdr *>(rep);
  if (rh->nlmsg_type == NLMSG_ERROR) {
    const auto *err = reinterpret_cast<const nlmsgerr *>(NLMSG_DATA(rh));
    if (err->error == 0) {
      last_err_ = 0;
      return true;
    }
    last_err_ = err->error < 0 ? -err->error : EIO;
    if (last_err_ == ENOENT || last_err_ == EPROTONOSUPPORT)
      close_socket();
    return false;
  }

  last_err_ = 0;
  return true;
}

bool NetlinkClient::send_begin(std::uint32_t kind) {
  kaux_begin b{};
  b.kind = kind;
  for (int attempt = 0; attempt < 4; ++attempt) {
    if (send_cmd_ack(KAUX_CMD_BEGIN, &b, sizeof(b)))
      return true;
    if (last_err_ != EBUSY)
      return false;
    ::usleep(200000);
  }
  return false;
}

bool NetlinkClient::send_end(std::uint32_t flags) {
  if (flags == 0u)
    return send_cmd_ack(KAUX_CMD_END, nullptr, 0);
  kaux_end e{};
  e.flags = flags;
  return send_cmd_ack(KAUX_CMD_END, &e, sizeof(e));
}

bool NetlinkClient::ping() { return send_cmd_ack(KAUX_CMD_PING, nullptr, 0); }

bool NetlinkClient::refresh() {
  return send_cmd_ack(KAUX_CMD_REFRESH, nullptr, 0);
}

std::optional<kaux_status> NetlinkClient::status() {
  if (!ensure_connected())
    return std::nullopt;

  std::vector<std::uint8_t> buf(4096, 0);
  auto *nlh = reinterpret_cast<nlmsghdr *>(buf.data());
  auto *gh = reinterpret_cast<genlmsghdr *>(NLMSG_DATA(nlh));
  const std::uint32_t seq = seq_++;

  nlh->nlmsg_type = family_id_;
  nlh->nlmsg_flags = NLM_F_REQUEST;
  nlh->nlmsg_seq = seq;
  gh->cmd = KAUX_CMD_STATUS;
  gh->version = KAUX_FAMILY_VERSION;
  nlh->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;

  if (!send_all_nl(fd_, buf.data(), nlh->nlmsg_len, last_err_)) {
    close_socket();
    return std::nullopt;
  }

  const ssize_t n = recv_nl_seq(fd_, buf.data(), buf.size(), seq, last_err_);
  if (n < 0) {
    close_socket();
    return std::nullopt;
  }
  if (nlh->nlmsg_type == NLMSG_ERROR) {
    const auto *err = reinterpret_cast<const nlmsgerr *>(NLMSG_DATA(nlh));
    last_err_ = err->error < 0 ? -err->error : EPROTO;
    if (last_err_ == EPROTONOSUPPORT)
      close_socket();
    return std::nullopt;
  }

  const auto *rg = reinterpret_cast<const genlmsghdr *>(NLMSG_DATA(nlh));
  int left = static_cast<int>(nlh->nlmsg_len) - NLMSG_HDRLEN - GENL_HDRLEN;
  const auto *ra = reinterpret_cast<const nlattr *>(
      reinterpret_cast<const std::uint8_t *>(rg) + GENL_HDRLEN);

  while (left >= NLA_HDRLEN && ra->nla_len >= NLA_HDRLEN &&
         ra->nla_len <= static_cast<std::uint16_t>(left)) {
    if ((ra->nla_type & NLA_TYPE_MASK) == KAUX_ATTR_STATUS &&
        ra->nla_len >= NLA_HDRLEN + sizeof(kaux_status)) {
      kaux_status st{};
      std::memcpy(&st, reinterpret_cast<const std::uint8_t *>(ra) + NLA_HDRLEN,
                  sizeof(st));
      if (st.magic != KAUX_STATUS_MAGIC || st.size != sizeof(st) ||
          st.version != KAUX_FAMILY_VERSION) {
        last_err_ = EBADMSG;
        return std::nullopt;
      }
      last_err_ = 0;
      return st;
    }
    const int step = static_cast<int>(NLA_ALIGN(ra->nla_len));
    left -= step;
    ra = reinterpret_cast<const nlattr *>(
        reinterpret_cast<const std::uint8_t *>(ra) + step);
  }

  last_err_ = ENOENT;
  return std::nullopt;
}

bool NetlinkClient::push_token(const std::array<std::uint32_t, 4> &token) {
  if (!send_begin(KAUX_KIND_TOKEN))
    return false;
  std::uint32_t payload[5];
  payload[0] = 4u;
  for (std::size_t i = 0; i < 4; ++i)
    payload[1 + i] = token[i];
  if (!send_cmd_ack(KAUX_CMD_BATCH, payload, sizeof(payload)))
    return false;
  return send_end(0u);
}

bool NetlinkClient::push_policy(std::span<const PolicyPair> pairs,
                                bool defer_dir) {
  if (pairs.size() > kMaxPairs) {
    last_err_ = E2BIG;
    return false;
  }
  if (!send_begin(KAUX_KIND_POLICY))
    return false;

  const std::size_t per_batch =
      (kMaxBatchPayload - sizeof(kaux_batch)) / sizeof(kaux_policy_rec);
  std::vector<std::uint8_t> blob;
  blob.reserve(kMaxBatchPayload);

  for (std::size_t off = 0; off < pairs.size(); off += per_batch) {
    const std::size_t chunk = std::min(per_batch, pairs.size() - off);
    blob.resize(sizeof(kaux_batch) + chunk * sizeof(kaux_policy_rec));
    kaux_batch hdr{};
    hdr.count = static_cast<std::uint32_t>(chunk);
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    for (std::size_t i = 0; i < chunk; ++i) {
      kaux_policy_rec rec{};
      rec.caller = pairs[off + i].caller;
      rec.target = pairs[off + i].target;
      std::memcpy(blob.data() + sizeof(hdr) + i * sizeof(rec), &rec,
                  sizeof(rec));
    }
    if (!send_cmd_ack(KAUX_CMD_BATCH, blob.data(), blob.size()))
      return false;
  }

  return send_end(defer_dir ? KAUX_END_F_DEFER_DIR : 0u);
}

bool NetlinkClient::push_names(std::span<const HiddenName> names) {
  if (!send_begin(KAUX_KIND_NAMES))
    return false;

  std::vector<std::uint8_t> blob;
  blob.reserve(kMaxBatchPayload);

  std::size_t idx = 0;
  while (idx < names.size()) {
    blob.clear();
    blob.resize(sizeof(kaux_batch), 0);
    std::uint32_t count = 0;

    while (idx < names.size()) {
      const auto &item = names[idx];
      const std::size_t nlen = item.name.size();
      const std::size_t pad = (nlen + 3u) & ~std::size_t{3u};
      const std::size_t rec_size = sizeof(kaux_name_rec) + pad;
      if (count > 0 && blob.size() + rec_size > kMaxBatchPayload)
        break;
      if (blob.size() + rec_size > kMaxBatchPayload) {
        last_err_ = E2BIG;
        return false;
      }

      const std::size_t at = blob.size();
      blob.resize(at + rec_size, 0);
      kaux_name_rec rec{};
      rec.op = KAUX_OP_ADD;
      rec.caller = item.caller;
      rec.name_len = static_cast<std::uint32_t>(nlen);
      std::memcpy(blob.data() + at, &rec, sizeof(rec));
      std::memcpy(blob.data() + at + sizeof(rec), item.name.data(), nlen);
      ++count;
      ++idx;
    }

    kaux_batch hdr{};
    hdr.count = count;
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    if (!send_cmd_ack(KAUX_CMD_BATCH, blob.data(), blob.size()))
      return false;
  }

  return send_end(0u);
}

bool NetlinkClient::push_apks(std::span<const ApkEntry> entries) {
  if (entries.size() > kMaxApks) {
    last_err_ = E2BIG;
    return false;
  }
  if (!send_begin(KAUX_KIND_APKS))
    return false;

  std::vector<std::uint8_t> blob;
  blob.reserve(kMaxBatchPayload);

  std::size_t idx = 0;
  while (idx < entries.size()) {
    blob.clear();
    blob.resize(sizeof(kaux_batch), 0);
    std::uint32_t count = 0;

    while (idx < entries.size()) {
      const auto &e = entries[idx];
      const std::size_t plen = e.op == KAUX_OP_ADD ? e.path.size() : 0u;
      const std::size_t pad = (plen + 3u) & ~std::size_t{3u};
      const std::size_t rec_size = sizeof(kaux_apk_rec) + pad;
      if (count > 0 && blob.size() + rec_size > kMaxBatchPayload)
        break;
      if (blob.size() + rec_size > kMaxBatchPayload) {
        last_err_ = E2BIG;
        return false;
      }

      const std::size_t at = blob.size();
      blob.resize(at + rec_size, 0);
      kaux_apk_rec rec{};
      rec.op = e.op;
      rec.uid = e.uid;
      rec.dev = e.dev;
      rec.ino_low = static_cast<std::uint32_t>(e.ino & 0xffffffffu);
      rec.ino_high = static_cast<std::uint32_t>(e.ino >> 32);
      rec.path_bytes = static_cast<std::uint32_t>(plen);
      std::memcpy(blob.data() + at, &rec, sizeof(rec));
      if (plen > 0)
        std::memcpy(blob.data() + at + sizeof(rec), e.path.data(), plen);
      ++count;
      ++idx;
    }

    kaux_batch hdr{};
    hdr.count = count;
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    if (!send_cmd_ack(KAUX_CMD_BATCH, blob.data(), blob.size()))
      return false;
  }

  return send_end(0u);
}

} // namespace tosya_sync
