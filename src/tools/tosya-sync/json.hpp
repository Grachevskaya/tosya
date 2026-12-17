// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace tosya_sync {

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue, std::less<>>;

struct JsonValue {
  using Storage = std::variant<std::nullptr_t, bool, std::int64_t, double,
                               std::string, JsonArray, JsonObject>;

  Storage data = nullptr;

  [[nodiscard]] bool is_null() const {
    return std::holds_alternative<std::nullptr_t>(data);
  }
  [[nodiscard]] bool is_bool() const {
    return std::holds_alternative<bool>(data);
  }
  [[nodiscard]] bool is_int() const {
    return std::holds_alternative<std::int64_t>(data);
  }
  [[nodiscard]] bool is_string() const {
    return std::holds_alternative<std::string>(data);
  }
  [[nodiscard]] bool is_array() const {
    return std::holds_alternative<JsonArray>(data);
  }
  [[nodiscard]] bool is_object() const {
    return std::holds_alternative<JsonObject>(data);
  }

  [[nodiscard]] bool as_bool(bool fallback = false) const {
    if (const auto *b = std::get_if<bool>(&data))
      return *b;
    return fallback;
  }

  [[nodiscard]] const std::string *as_string() const {
    return std::get_if<std::string>(&data);
  }

  [[nodiscard]] const JsonArray *as_array() const {
    return std::get_if<JsonArray>(&data);
  }

  [[nodiscard]] const JsonObject *as_object() const {
    return std::get_if<JsonObject>(&data);
  }

  [[nodiscard]] const JsonValue *find(std::string_view key) const {
    const auto *obj = as_object();
    if (!obj)
      return nullptr;
    const auto it = obj->find(key);
    return it == obj->end() ? nullptr : &it->second;
  }

  [[nodiscard]] bool get_bool(std::string_view key,
                              bool fallback = false) const {
    const JsonValue *v = find(key);
    return v ? v->as_bool(fallback) : fallback;
  }

  [[nodiscard]] const JsonArray *get_array(std::string_view key) const {
    const JsonValue *v = find(key);
    return v ? v->as_array() : nullptr;
  }

  [[nodiscard]] const JsonObject *get_object(std::string_view key) const {
    const JsonValue *v = find(key);
    return v ? v->as_object() : nullptr;
  }
};

struct JsonParseResult {
  std::optional<JsonValue> value;
  std::string error;
};

[[nodiscard]] JsonParseResult parse_json(std::string_view text);

} // namespace tosya_sync
