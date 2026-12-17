// SPDX-License-Identifier: GPL-2.0
#include "xml_abx.hpp"

#include <cstring>

namespace tosya_sync {
namespace {

constexpr std::uint8_t kAbxMagic[4] = {'A', 'B', 'X', 0};

constexpr std::uint8_t kAbxStartDocument = 0;
constexpr std::uint8_t kAbxEndDocument = 1;
constexpr std::uint8_t kAbxStartTag = 2;
constexpr std::uint8_t kAbxEndTag = 3;
constexpr std::uint8_t kAbxText = 4;
constexpr std::uint8_t kAbxCdata = 5;
constexpr std::uint8_t kAbxEntityRef = 6;
constexpr std::uint8_t kAbxIgnorableWs = 7;
constexpr std::uint8_t kAbxProcessingInstr = 8;
constexpr std::uint8_t kAbxComment = 9;
constexpr std::uint8_t kAbxDocDecl = 10;
constexpr std::uint8_t kAbxAttribute = 15;

constexpr std::uint8_t kAbxTypeNull = 1;
constexpr std::uint8_t kAbxTypeString = 2;
constexpr std::uint8_t kAbxTypeStringInterned = 3;
constexpr std::uint8_t kAbxTypeBytesHex = 4;
constexpr std::uint8_t kAbxTypeBytesBase64 = 5;
constexpr std::uint8_t kAbxTypeInt = 6;
constexpr std::uint8_t kAbxTypeIntHex = 7;
constexpr std::uint8_t kAbxTypeLong = 8;
constexpr std::uint8_t kAbxTypeLongHex = 9;
constexpr std::uint8_t kAbxTypeFloat = 10;
constexpr std::uint8_t kAbxTypeDouble = 11;
constexpr std::uint8_t kAbxTypeTrue = 12;
constexpr std::uint8_t kAbxTypeFalse = 13;

constexpr std::uint16_t kAbxNewString = 0xffffu;
constexpr std::size_t kMaxInternedStrings = 1u << 20;

[[nodiscard]] bool is_xml_ws(std::uint8_t c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

[[nodiscard]] bool is_xml_name_char(std::uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':';
}

void append_utf8_cp(std::string &out, std::uint32_t cp) {
  if (cp <= 0x7fu) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7ffu) {
    out.push_back(static_cast<char>(0xc0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  } else if (cp <= 0xffffu) {
    out.push_back(static_cast<char>(0xe0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  } else if (cp <= 0x10ffffu) {
    out.push_back(static_cast<char>(0xf0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  }
}

} // namespace

XmlFormat detect_xml_format(std::span<const std::uint8_t> data) {
  if (data.size() >= sizeof(kAbxMagic) &&
      std::memcmp(data.data(), kAbxMagic, sizeof(kAbxMagic)) == 0)
    return XmlFormat::Abx;

  std::size_t i = 0;
  if (data.size() >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf)
    i = 3;
  while (i < data.size() && is_xml_ws(data[i]))
    ++i;
  if (i < data.size() && data[i] == '<')
    return XmlFormat::Text;
  return XmlFormat::Unknown;
}

XmlReader::XmlReader(std::span<const std::uint8_t> data)
    : data_(data), format_(detect_xml_format(data)) {
  if (format_ == XmlFormat::Abx) {
    pos_ = sizeof(kAbxMagic);
  } else if (format_ == XmlFormat::Text) {
    if (data_.size() >= 3 && data_[0] == 0xef && data_[1] == 0xbb &&
        data_[2] == 0xbf)
      pos_ = 3;
  } else {
    fail();
  }
}

void XmlReader::fail() {
  if (!failed_) {
    bad_at_ = pos_;
    bad_byte_ = pos_ < data_.size() ? data_[pos_] : 0;
  }
  failed_ = true;
}

bool XmlReader::need(std::size_t n) const {
  return !failed_ && n <= data_.size() - pos_;
}

std::uint8_t XmlReader::abx_u8() {
  if (!need(1)) {
    fail();
    return 0;
  }
  return data_[pos_++];
}

std::uint16_t XmlReader::abx_u16() {
  if (!need(2)) {
    fail();
    return 0;
  }
  const auto v = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data_[pos_]) << 8) | data_[pos_ + 1]);
  pos_ += 2;
  return v;
}

std::uint32_t XmlReader::abx_u32() {
  if (!need(4)) {
    fail();
    return 0;
  }
  const std::uint32_t v = (static_cast<std::uint32_t>(data_[pos_]) << 24) |
                          (static_cast<std::uint32_t>(data_[pos_ + 1]) << 16) |
                          (static_cast<std::uint32_t>(data_[pos_ + 2]) << 8) |
                          static_cast<std::uint32_t>(data_[pos_ + 3]);
  pos_ += 4;
  return v;
}

std::uint64_t XmlReader::abx_u64() {
  const std::uint64_t hi = abx_u32();
  const std::uint64_t lo = abx_u32();
  return (hi << 32) | lo;
}

bool XmlReader::abx_skip(std::size_t n) {
  if (!need(n)) {
    fail();
    return false;
  }
  pos_ += n;
  return true;
}

bool XmlReader::decode_mutf8(const char *raw, std::size_t len,
                             std::string &out) {
  out.clear();
  out.reserve(len);
  for (std::size_t i = 0; i < len;) {
    const auto c = static_cast<std::uint8_t>(raw[i]);
    if (c < 0x80u) {
      out.push_back(static_cast<char>(c));
      ++i;
      continue;
    }
    if ((c & 0xe0u) == 0xc0u && i + 1 < len) {
      const auto c2 = static_cast<std::uint8_t>(raw[i + 1]);
      if ((c2 & 0xc0u) != 0x80u) {
        fail();
        return false;
      }
      if (c == 0xc0u && c2 == 0x80u) {
        out.push_back('\0');
      } else {
        out.push_back(static_cast<char>(c));
        out.push_back(static_cast<char>(c2));
      }
      i += 2;
      continue;
    }
    if ((c & 0xf0u) == 0xe0u && i + 2 < len) {
      out.append(raw + i, 3);
      i += 3;
      continue;
    }
    if ((c & 0xf8u) == 0xf0u && i + 3 < len) {
      out.append(raw + i, 4);
      i += 4;
      continue;
    }
    fail();
    return false;
  }
  return true;
}

std::string_view XmlReader::abx_plain_utf() {
  const std::uint16_t len = abx_u16();
  if (failed_ || !need(len)) {
    fail();
    return {};
  }
  const char *raw = reinterpret_cast<const char *>(data_.data() + pos_);
  pos_ += len;
  if (!decode_mutf8(raw, len, scratch_))
    return {};
  return scratch_;
}

std::string_view XmlReader::abx_interned() {
  const std::uint16_t ref = abx_u16();
  if (failed_)
    return {};
  if (ref != kAbxNewString) {
    if (ref >= abx_table_.size()) {
      fail();
      return {};
    }
    return abx_table_[ref];
  }
  const std::uint16_t len = abx_u16();
  if (failed_ || !need(len)) {
    fail();
    return {};
  }
  const char *raw = reinterpret_cast<const char *>(data_.data() + pos_);
  pos_ += len;
  if (abx_table_.size() >= kMaxInternedStrings) {
    fail();
    return {};
  }
  std::string decoded;
  if (!decode_mutf8(raw, len, decoded))
    return {};
  abx_table_.emplace_back(std::move(decoded));
  return abx_table_.back();
}

XmlEvent XmlReader::next_abx() {
  XmlEvent ev;
  for (;;) {
    const std::uint8_t token = abx_u8();
    if (failed_)
      return ev;
    const auto type = static_cast<std::uint8_t>(token >> 4);
    const auto code = static_cast<std::uint8_t>(token & 0x0fu);

    switch (code) {
    case kAbxStartDocument:
      continue;
    case kAbxEndDocument:
      ev.kind = XmlEvent::Kind::EndDocument;
      return ev;
    case kAbxStartTag:
      ev.name = abx_interned();
      if (failed_)
        return ev;
      ev.kind = XmlEvent::Kind::StartTag;
      return ev;
    case kAbxEndTag:
      ev.name = abx_interned();
      if (failed_)
        return ev;
      ev.kind = XmlEvent::Kind::EndTag;
      return ev;
    case kAbxText:
    case kAbxCdata:
    case kAbxEntityRef:
    case kAbxIgnorableWs:
    case kAbxProcessingInstr:
    case kAbxComment:
    case kAbxDocDecl:
      if (type == kAbxTypeStringInterned)
        (void)abx_interned();
      else if (type == kAbxTypeNull)
        (void)0;
      else
        (void)abx_plain_utf();
      if (failed_)
        return ev;
      continue;
    case kAbxAttribute: {
      ev.name = abx_interned();
      if (failed_)
        return ev;
      switch (type) {
      case kAbxTypeNull:
        break;
      case kAbxTypeString:
        ev.value = abx_plain_utf();
        break;
      case kAbxTypeStringInterned:
        ev.value = abx_interned();
        break;
      case kAbxTypeBytesHex:
      case kAbxTypeBytesBase64: {
        const std::uint16_t len = abx_u16();
        if (!abx_skip(len))
          return ev;
        break;
      }
      case kAbxTypeInt:
      case kAbxTypeIntHex:
        ev.number = abx_u32();
        ev.numeric = true;
        break;
      case kAbxTypeLong:
      case kAbxTypeLongHex:
        ev.number = abx_u64();
        ev.numeric = true;
        break;
      case kAbxTypeFloat:
        if (!abx_skip(4))
          return ev;
        break;
      case kAbxTypeDouble:
        if (!abx_skip(8))
          return ev;
        break;
      case kAbxTypeTrue:
        ev.number = 1;
        ev.numeric = true;
        break;
      case kAbxTypeFalse:
        ev.number = 0;
        ev.numeric = true;
        break;
      default:
        fail();
        return ev;
      }
      if (failed_)
        return ev;
      ev.kind = XmlEvent::Kind::Attribute;
      return ev;
    }
    default:
      fail();
      return ev;
    }
  }
}

void XmlReader::text_skip_ws() {
  while (pos_ < data_.size() && is_xml_ws(data_[pos_]))
    ++pos_;
}

std::string_view XmlReader::text_read_name() {
  const std::size_t start = pos_;
  while (pos_ < data_.size() && is_xml_name_char(data_[pos_]))
    ++pos_;
  return std::string_view(reinterpret_cast<const char *>(data_.data() + start),
                          pos_ - start);
}

bool XmlReader::text_read_attr_value(std::string &out) {
  out.clear();
  if (pos_ >= data_.size()) {
    fail();
    return false;
  }
  const std::uint8_t quote = data_[pos_];
  if (quote != '"' && quote != '\'') {
    fail();
    return false;
  }
  ++pos_;
  while (pos_ < data_.size()) {
    const std::uint8_t c = data_[pos_++];
    if (c == quote)
      return true;
    if (c != '&') {
      out.push_back(static_cast<char>(c));
      continue;
    }
    const std::size_t ref_start = pos_;
    while (pos_ < data_.size() && data_[pos_] != ';' && pos_ - ref_start < 16)
      ++pos_;
    if (pos_ >= data_.size() || data_[pos_] != ';') {
      fail();
      return false;
    }
    const std::string_view ent(
        reinterpret_cast<const char *>(data_.data() + ref_start),
        pos_ - ref_start);
    ++pos_; // skip ';'
    if (ent == "amp") {
      out.push_back('&');
    } else if (ent == "lt") {
      out.push_back('<');
    } else if (ent == "gt") {
      out.push_back('>');
    } else if (ent == "quot") {
      out.push_back('"');
    } else if (ent == "apos") {
      out.push_back('\'');
    } else if (ent.size() >= 2 && ent[0] == '#') {
      std::uint32_t cp = 0;
      const bool hex = ent[1] == 'x' || ent[1] == 'X';
      const std::size_t idx0 = hex ? 2 : 1;
      if (idx0 >= ent.size()) {
        fail();
        return false;
      }
      for (std::size_t i = idx0; i < ent.size(); ++i) {
        const char d = ent[i];
        std::uint32_t digit = 0;
        if (d >= '0' && d <= '9')
          digit = static_cast<std::uint32_t>(d - '0');
        else if (hex && d >= 'a' && d <= 'f')
          digit = static_cast<std::uint32_t>(d - 'a' + 10);
        else if (hex && d >= 'A' && d <= 'F')
          digit = static_cast<std::uint32_t>(d - 'A' + 10);
        else {
          fail();
          return false;
        }
        cp = cp * (hex ? 16u : 10u) + digit;
        if (cp > 0x10ffffu) {
          fail();
          return false;
        }
      }
      append_utf8_cp(out, cp);
    } else {
      fail();
      return false;
    }
  }
  fail();
  return false;
}

XmlEvent XmlReader::next_text() {
  XmlEvent ev;

  if (pending_self_close_) {
    pending_self_close_ = false;
    ev.kind = XmlEvent::Kind::EndTag;
    ev.name = current_tag_;
    return ev;
  }

  if (in_start_tag_) {
    text_skip_ws();
    if (pos_ >= data_.size()) {
      fail();
      return ev;
    }
    if (data_[pos_] == '>') {
      ++pos_;
      in_start_tag_ = false;
    } else if (data_[pos_] == '/' && pos_ + 1 < data_.size() &&
               data_[pos_ + 1] == '>') {
      pos_ += 2;
      in_start_tag_ = false;
      ev.kind = XmlEvent::Kind::EndTag;
      ev.name = current_tag_;
      return ev;
    } else {
      const std::string_view nm = text_read_name();
      if (nm.empty()) {
        fail();
        return ev;
      }
      attr_name_.assign(nm);
      text_skip_ws();
      if (pos_ >= data_.size() || data_[pos_] != '=') {
        fail();
        return ev;
      }
      ++pos_;
      text_skip_ws();
      if (!text_read_attr_value(attr_value_))
        return ev;
      ev.kind = XmlEvent::Kind::Attribute;
      ev.name = attr_name_;
      ev.value = attr_value_;
      return ev;
    }
  }

  for (;;) {
    while (pos_ < data_.size() && data_[pos_] != '<')
      ++pos_;
    if (pos_ >= data_.size()) {
      ev.kind = XmlEvent::Kind::EndDocument;
      return ev;
    }
    ++pos_; // skip '<'
    if (pos_ >= data_.size()) {
      fail();
      return ev;
    }

    if (data_[pos_] == '?') {
      // Processing instruction: <? ... ?>
      ++pos_;
      bool closed = false;
      while (pos_ + 1 < data_.size()) {
        if (data_[pos_] == '?' && data_[pos_ + 1] == '>') {
          pos_ += 2;
          closed = true;
          break;
        }
        ++pos_;
      }
      if (!closed) {
        fail();
        return ev;
      }
      continue;
    }

    if (data_[pos_] == '!') {
      ++pos_;
      if (pos_ + 1 < data_.size() && data_[pos_] == '-' &&
          data_[pos_ + 1] == '-') {
        // Comment: <!-- ... -->
        pos_ += 2;
        bool closed = false;
        while (pos_ + 2 < data_.size()) {
          if (data_[pos_] == '-' && data_[pos_ + 1] == '-' &&
              data_[pos_ + 2] == '>') {
            pos_ += 3;
            closed = true;
            break;
          }
          ++pos_;
        }
        if (!closed) {
          fail();
          return ev;
        }
        continue;
      }
      if (pos_ + 6 < data_.size() &&
          std::memcmp(data_.data() + pos_, "[CDATA[", 7) == 0) {
        pos_ += 7;
        bool closed = false;
        while (pos_ + 2 < data_.size()) {
          if (data_[pos_] == ']' && data_[pos_ + 1] == ']' &&
              data_[pos_ + 2] == '>') {
            pos_ += 3;
            closed = true;
            break;
          }
          ++pos_;
        }
        if (!closed) {
          fail();
          return ev;
        }
        continue;
      }
      // DOCTYPE or other declaration: skip to matching '>'
      int depth = 1;
      while (pos_ < data_.size() && depth > 0) {
        if (data_[pos_] == '<')
          ++depth;
        else if (data_[pos_] == '>')
          --depth;
        ++pos_;
      }
      if (depth != 0) {
        fail();
        return ev;
      }
      continue;
    }

    if (data_[pos_] == '/') {
      ++pos_;
      const std::string_view nm = text_read_name();
      if (nm.empty()) {
        fail();
        return ev;
      }
      current_tag_.assign(nm);
      text_skip_ws();
      if (pos_ >= data_.size() || data_[pos_] != '>') {
        fail();
        return ev;
      }
      ++pos_;
      ev.kind = XmlEvent::Kind::EndTag;
      ev.name = current_tag_;
      return ev;
    }

    const std::string_view nm = text_read_name();
    if (nm.empty()) {
      fail();
      return ev;
    }
    current_tag_.assign(nm);
    in_start_tag_ = true;
    ev.kind = XmlEvent::Kind::StartTag;
    ev.name = current_tag_;
    return ev;
  }
}

XmlEvent XmlReader::next() {
  if (failed_)
    return XmlEvent{};
  if (format_ == XmlFormat::Abx)
    return next_abx();
  return next_text();
}

} // namespace tosya_sync
