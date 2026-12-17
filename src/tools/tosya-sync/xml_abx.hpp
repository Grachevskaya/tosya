// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <span>
#include <string>
#include <string_view>

namespace tosya_sync {

struct XmlEvent {
  enum class Kind {
    Bad,
    StartTag,
    EndTag,
    Attribute,
    EndDocument,
  };

  Kind kind = Kind::Bad;
  std::string_view name;
  std::string_view value;
  std::uint64_t number = 0;
  bool numeric = false;
};

enum class XmlFormat {
  Unknown,
  Abx,
  Text,
};

[[nodiscard]] XmlFormat detect_xml_format(std::span<const std::uint8_t> data);

/*
 * Unified pull reader for Android packages.xml supporting both Android 12+
 * ABX binary XML ("ABX\0") and legacy plain-text XML.
 */
class XmlReader {
public:
  explicit XmlReader(std::span<const std::uint8_t> data);

  [[nodiscard]] XmlEvent next();
  [[nodiscard]] bool failed() const { return failed_; }
  [[nodiscard]] std::size_t bad_offset() const { return bad_at_; }
  [[nodiscard]] std::uint8_t bad_byte() const { return bad_byte_; }

private:
  // Shared error helpers
  void fail();
  [[nodiscard]] bool need(std::size_t n) const;

  // ABX helpers
  [[nodiscard]] XmlEvent next_abx();
  [[nodiscard]] std::uint8_t abx_u8();
  [[nodiscard]] std::uint16_t abx_u16();
  [[nodiscard]] std::uint32_t abx_u32();
  [[nodiscard]] std::uint64_t abx_u64();
  [[nodiscard]] bool abx_skip(std::size_t n);
  [[nodiscard]] bool decode_mutf8(const char *raw, std::size_t len,
                                  std::string &out);
  [[nodiscard]] std::string_view abx_plain_utf();
  [[nodiscard]] std::string_view abx_interned();

  // Text XML helpers
  [[nodiscard]] XmlEvent next_text();
  void text_skip_ws();
  [[nodiscard]] std::string_view text_read_name();
  [[nodiscard]] bool text_read_attr_value(std::string &out);

  std::span<const std::uint8_t> data_;
  XmlFormat format_ = XmlFormat::Unknown;
  std::size_t pos_ = 0;
  std::size_t bad_at_ = 0;
  std::uint8_t bad_byte_ = 0;
  bool failed_ = false;

  // ABX interning table + single reused scratch string for plain payloads.
  std::deque<std::string> abx_table_;
  std::string scratch_;

  // Text XML state
  bool in_start_tag_ = false;
  bool pending_self_close_ = false;
  std::string current_tag_;
  std::string attr_name_;
  std::string attr_value_;
};

} // namespace tosya_sync
