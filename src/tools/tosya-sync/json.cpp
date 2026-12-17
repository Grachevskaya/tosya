// SPDX-License-Identifier: GPL-2.0
#include "json.hpp"

#include <cerrno>
#include <cstdlib>

namespace tosya_sync {
namespace {

constexpr int kMaxDepth = 64;

class Parser {
public:
  explicit Parser(std::string_view text) : s_(text) {}

  JsonParseResult run() {
    JsonParseResult res;
    // Allow optional UTF-8 BOM at the start of file.
    if (s_.size() >= 3 && static_cast<unsigned char>(s_[0]) == 0xef &&
        static_cast<unsigned char>(s_[1]) == 0xbb &&
        static_cast<unsigned char>(s_[2]) == 0xbf)
      pos_ = 3;

    skip_ws();
    auto val = parse_value(0);
    if (!val) {
      res.error = err_.empty() ? "invalid json" : std::move(err_);
      return res;
    }
    skip_ws();
    if (pos_ != s_.size()) {
      res.error = "trailing characters after json root";
      return res;
    }
    res.value = std::move(*val);
    return res;
  }

private:
  void fail(std::string msg) {
    if (err_.empty())
      err_ = std::move(msg);
  }

  void skip_ws() {
    while (pos_ < s_.size()) {
      const char c = s_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
        ++pos_;
      else
        break;
    }
  }

  bool consume(char want) {
    if (pos_ < s_.size() && s_[pos_] == want) {
      ++pos_;
      return true;
    }
    return false;
  }

  bool consume_literal(std::string_view lit) {
    if (s_.substr(pos_, lit.size()) == lit) {
      pos_ += lit.size();
      return true;
    }
    return false;
  }

  static void append_utf8(std::string &out, std::uint32_t cp) {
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

  std::optional<std::uint16_t> parse_hex4() {
    if (pos_ + 4 > s_.size()) {
      fail("truncated \\u escape");
      return std::nullopt;
    }
    std::uint16_t val = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = s_[pos_++];
      val = static_cast<std::uint16_t>(val << 4);
      if (c >= '0' && c <= '9')
        val |= static_cast<std::uint16_t>(c - '0');
      else if (c >= 'a' && c <= 'f')
        val |= static_cast<std::uint16_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F')
        val |= static_cast<std::uint16_t>(c - 'A' + 10);
      else {
        fail("invalid hex digit in \\u escape");
        return std::nullopt;
      }
    }
    return val;
  }

  std::optional<std::string> parse_string() {
    if (!consume('"')) {
      fail("expected '\"'");
      return std::nullopt;
    }
    std::string out;
    while (pos_ < s_.size()) {
      const auto ch = static_cast<unsigned char>(s_[pos_++]);
      if (ch == '"')
        return out;
      if (ch < 0x20u) {
        fail("unescaped control character in string");
        return std::nullopt;
      }
      if (ch != '\\') {
        out.push_back(static_cast<char>(ch));
        continue;
      }
      if (pos_ >= s_.size()) {
        fail("truncated escape sequence");
        return std::nullopt;
      }
      const char esc = s_[pos_++];
      switch (esc) {
      case '"':
      case '\\':
      case '/':
        out.push_back(esc);
        break;
      case 'b':
        out.push_back('\b');
        break;
      case 'f':
        out.push_back('\f');
        break;
      case 'n':
        out.push_back('\n');
        break;
      case 'r':
        out.push_back('\r');
        break;
      case 't':
        out.push_back('\t');
        break;
      case 'u': {
        const auto hi = parse_hex4();
        if (!hi)
          return std::nullopt;
        std::uint32_t cp = *hi;
        if (cp >= 0xd800u && cp <= 0xdbffu) {
          if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
            fail("unpaired high surrogate");
            return std::nullopt;
          }
          pos_ += 2;
          const auto lo = parse_hex4();
          if (!lo || *lo < 0xdc00u || *lo > 0xdfffu) {
            fail("invalid low surrogate");
            return std::nullopt;
          }
          cp = 0x10000u + (((cp - 0xd800u) << 10) | (*lo - 0xdc00u));
        } else if (cp >= 0xdc00u && cp <= 0xdfffu) {
          fail("unexpected low surrogate");
          return std::nullopt;
        }
        append_utf8(out, cp);
        break;
      }
      default:
        fail("invalid escape character");
        return std::nullopt;
      }
    }
    fail("unterminated string");
    return std::nullopt;
  }

  std::optional<JsonValue> parse_number() {
    const std::size_t start = pos_;
    if (pos_ < s_.size() && s_[pos_] == '-')
      ++pos_;
    if (pos_ >= s_.size()) {
      fail("truncated number");
      return std::nullopt;
    }
    if (s_[pos_] == '0') {
      ++pos_;
    } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9')
        ++pos_;
    } else {
      fail("invalid number");
      return std::nullopt;
    }

    bool is_float = false;
    if (pos_ < s_.size() && s_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        fail("invalid fractional part");
        return std::nullopt;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9')
        ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-'))
        ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        fail("invalid exponent");
        return std::nullopt;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9')
        ++pos_;
    }

    const std::string token(s_.substr(start, pos_ - start));
    char *end = nullptr;
    if (!is_float) {
      errno = 0;
      const long long iv = std::strtoll(token.c_str(), &end, 10);
      if (errno == 0 && end == token.c_str() + token.size())
        return JsonValue{static_cast<std::int64_t>(iv)};
    }
    errno = 0;
    const double dv = std::strtod(token.c_str(), &end);
    if (errno != 0 || end != token.c_str() + token.size()) {
      fail("number out of range");
      return std::nullopt;
    }
    return JsonValue{dv};
  }

  std::optional<JsonValue> parse_array(int depth) {
    if (!consume('['))
      return std::nullopt;
    JsonArray arr;
    skip_ws();
    if (consume(']'))
      return JsonValue{std::move(arr)};
    for (;;) {
      skip_ws();
      auto elem = parse_value(depth + 1);
      if (!elem)
        return std::nullopt;
      arr.push_back(std::move(*elem));
      skip_ws();
      if (consume(']'))
        return JsonValue{std::move(arr)};
      if (!consume(',')) {
        fail("expected ',' or ']' in array");
        return std::nullopt;
      }
    }
  }

  std::optional<JsonValue> parse_object(int depth) {
    if (!consume('{'))
      return std::nullopt;
    JsonObject obj;
    skip_ws();
    if (consume('}'))
      return JsonValue{std::move(obj)};
    for (;;) {
      skip_ws();
      auto key = parse_string();
      if (!key)
        return std::nullopt;
      skip_ws();
      if (!consume(':')) {
        fail("expected ':' after object key");
        return std::nullopt;
      }
      skip_ws();
      auto val = parse_value(depth + 1);
      if (!val)
        return std::nullopt;
      obj.insert_or_assign(std::move(*key), std::move(*val));
      skip_ws();
      if (consume('}'))
        return JsonValue{std::move(obj)};
      if (!consume(',')) {
        fail("expected ',' or '}' in object");
        return std::nullopt;
      }
    }
  }

  std::optional<JsonValue> parse_value(int depth) {
    if (depth > kMaxDepth) {
      fail("json nesting exceeds limit");
      return std::nullopt;
    }
    if (pos_ >= s_.size()) {
      fail("unexpected end of json");
      return std::nullopt;
    }
    switch (s_[pos_]) {
    case '{':
      return parse_object(depth);
    case '[':
      return parse_array(depth);
    case '"': {
      auto str = parse_string();
      if (!str)
        return std::nullopt;
      return JsonValue{std::move(*str)};
    }
    case 't':
      if (consume_literal("true"))
        return JsonValue{true};
      fail("invalid literal");
      return std::nullopt;
    case 'f':
      if (consume_literal("false"))
        return JsonValue{false};
      fail("invalid literal");
      return std::nullopt;
    case 'n':
      if (consume_literal("null"))
        return JsonValue{nullptr};
      fail("invalid literal");
      return std::nullopt;
    default:
      if (s_[pos_] == '-' || (s_[pos_] >= '0' && s_[pos_] <= '9'))
        return parse_number();
      fail("unexpected token in json");
      return std::nullopt;
    }
  }

  std::string_view s_;
  std::size_t pos_ = 0;
  std::string err_;
};

} // namespace

JsonParseResult parse_json(std::string_view text) {
  Parser parser(text);
  return parser.run();
}

} // namespace tosya_sync
