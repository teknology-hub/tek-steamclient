//===-- parsing.cpp - JSON parsing related functions for CM client --------===//
//
// Copyright (c) 2026 Nuclearist <nuclearist@teknology-hub.com>
// Part of tek-steamclient, under the GNU General Public License v3.0 or later
// See https://github.com/teknology-hub/tek-steamclient/blob/main/COPYING for
//    license information.
// SPDX-License-Identifier: GPL-3.0-or-later
//
//===----------------------------------------------------------------------===//
///
/// @file
/// Implementation of @ref tsci_cm_parse_srv_list and
///    @ref tsc_cm_parse_auth_token, both of which involve JSON parsing.
///
//===----------------------------------------------------------------------===//
#include "tek-steamclient/cm.h"

#include "common/mkres.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <simdjson.h>
#include <sodium/utils.h>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace {

/// Inline deleter type for @ref tsc_cm_srv_ent.
struct [[gnu::visibility("internal")]] pending_del {
  void operator()(tsc_cm_srv_ent *_Nonnull ent) noexcept { std::free(ent); }
};

} // namespace

using namespace simdjson;
using namespace tek::steamclient;

extern "C" {

tsc_cm_srv_list tsci_cm_parse_srv_list(const void *buf, size_t size,
                                       tsc_res *res) {
  const padded_input input{static_cast<const char *>(buf), size};
  ondemand::parser parser;
  ondemand::document doc;
  const auto err{[res](tsc_status status) {
    if (res) {
      *res = mkres(status);
    }
  }};
  if (parser.iterate(input).get(doc)) {
    err(TSC_STATUS_json_parse);
    return {};
  }
  ondemand::object response;
  if (doc["response"].get_object().get(response)) {
    err(TSC_STATUS_invalid_data);
    return {};
  }
  ondemand::array serverlist;
  if (response["serverlist"].get_array().get(serverlist)) {
    err(TSC_STATUS_invalid_data);
    return {};
  }
  std::size_t num_srvs;
  if (serverlist.count_elements().get(num_srvs)) {
    err(TSC_STATUS_json_parse);
    return {};
  }
  if (!num_srvs) {
    err(TSC_STATUS_cm_server_list_empty);
    return {};
  }
  std::size_t str_size{};
  for (auto element : serverlist) {
    ondemand::object ent;
    if (element.get_object().get(ent)) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    std::string_view endpoint;
    if (ent["endpoint"].get_string().get(endpoint)) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    const auto colon_pos{endpoint.find(':')};
    if (colon_pos == endpoint.npos || !colon_pos) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    str_size += colon_pos + 1;
  }
  std::unique_ptr<tsc_cm_srv_ent, pending_del> srvs{
      static_cast<tsc_cm_srv_ent *>(
          std::malloc(num_srvs * sizeof(tsc_cm_srv_ent) + str_size))};
  if (!srvs) {
    err(TSC_STATUS_mem_alloc);
    return {};
  }
  const std::span span{srvs.get(), num_srvs};
  auto cur_srv{span.begin()};
  serverlist.reset();
  for (auto cur_str{reinterpret_cast<char *>(std::to_address(span.end()))};
       auto element : serverlist) {
    ondemand::object ent;
    if (element.get_object().get(ent)) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    std::string_view endpoint;
    if (ent["endpoint"].get_string().get(endpoint)) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    const auto colon_pos{endpoint.find(':')};
    std::uint16_t port;
    if (std::from_chars(&endpoint[colon_pos + 1], endpoint.end(), port).ec !=
        std::errc{}) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    float wtd_load;
    if (ent["wtd_load"].get_float().get(wtd_load)) {
      err(TSC_STATUS_invalid_data);
      return {};
    }
    *cur_srv++ = {.hostname = cur_str, .port = port, .wtd_load = wtd_load};
    cur_str = std::ranges::copy_n(endpoint.data(), colon_pos, cur_str).out;
    *cur_str++ = '\0';
  }
  std::ranges::sort(span, [](const auto &left, const auto &right) {
    if (left.port == 443 && right.port != 443) {
      return true;
    }
    if (left.port != 443 && right.port == 443) {
      return false;
    }
    return left.wtd_load < right.wtd_load;
  });
  return {.srvs = srvs.release(), .num_srvs = num_srvs};
}

bool tsc_cm_parse_auth_token(const char *token, tsc_cm_auth_token_info *info) {
  std::string_view view{token};
  // The token should contain 3 base64url strings separated by a dot, we need
  //    the second one
  const auto d1_pos{view.find('.')};
  if (d1_pos == view.npos) {
    return false;
  }
  const auto d2_pos{view.find('.', d1_pos + 1)};
  if (d2_pos == view.npos) {
    return false;
  }
  view = view.substr(d1_pos + 1, d2_pos - d1_pos - 1);
  auto json_len{view.length() / 4 * 3};
  if (const auto mod{view.length() % 4}; mod) {
    json_len += mod - 1;
  }
  std::string str;
  str.resize_and_overwrite(json_len + SIMDJSON_PADDING, [&view, json_len](
                                                            auto buf, auto) {
    std::size_t len;
    return sodium_base642bin(reinterpret_cast<unsigned char *>(buf), json_len,
                             view.data(), view.length(), nullptr, &len, nullptr,
                             sodium_base64_VARIANT_URLSAFE_NO_PADDING)
               ? 0
               : len;
  });
  if (str.empty()) {
    return false;
  }
  ondemand::parser parser;
  ondemand::document doc;
  if (parser.iterate(str).get(doc)) {
    return false;
  }
  if (doc["sub"].get_uint64_in_string().get(info->steam_id)) {
    return false;
  }
  uint64_t exp;
  if (doc["exp"].get_uint64().get(exp)) {
    return false;
  }
  info->expires = exp;
  uint32_t per;
  if (doc["per"].get_uint32().get(per)) {
    return false;
  }
  info->renewable = per == 1;
  return true;
}

} // extern "C"
