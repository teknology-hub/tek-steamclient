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
#include "utils.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <rapidjson/document.h>
#include <rapidjson/reader.h>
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

using namespace tek::steamclient;

extern "C" {

tsc_cm_srv_list tsci_cm_parse_srv_list(const void *buf, size_t size,
                                       tsc_res *res) {
  rapidjson::Document doc;
  doc.Parse<rapidjson::kParseStopWhenDoneFlag>(static_cast<const char *>(buf),
                                               size);
  if (doc.HasParseError() || !doc.IsObject()) {
    if (res) {
      *res = mkres(TSC_STATUS_json_parse);
    }
    return {};
  }
  const auto response{doc.FindMember("response")};
  if (response == doc.MemberEnd() || !response->value.IsObject()) {
    if (res) {
      *res = mkres(TSC_STATUS_invalid_data);
    }
    return {};
  }
  const auto serverlist{response->value.FindMember("serverlist")};
  if (serverlist == response->value.MemberEnd() ||
      !serverlist->value.IsArray()) {
    if (res) {
      *res = mkres(TSC_STATUS_invalid_data);
    }
    return {};
  }
  const auto serverlist_arr{serverlist->value.GetArray()};
  const auto num_srvs{serverlist_arr.Size()};
  if (!num_srvs) {
    if (res) {
      *res = mkres(TSC_STATUS_cm_server_list_empty);
    }
    return {};
  }
  std::size_t str_size{};
  for (const auto &ent : serverlist_arr) {
    const auto endpoint{ent.FindMember("endpoint")};
    if (endpoint == ent.MemberEnd() || !endpoint->value.IsString()) {
      if (res) {
        *res = mkres(TSC_STATUS_invalid_data);
      }
      return {};
    }
    const auto colon_pos{std::string_view{endpoint->value.GetString(),
                                          endpoint->value.GetStringLength()}
                             .find(':')};
    if (colon_pos == std::string_view::npos || !colon_pos) {
      if (res) {
        *res = mkres(TSC_STATUS_invalid_data);
      }
      return {};
    }
    str_size += colon_pos + 1;
  }
  std::unique_ptr<tsc_cm_srv_ent, pending_del> srvs{
      static_cast<tsc_cm_srv_ent *>(
          std::malloc(num_srvs * sizeof(tsc_cm_srv_ent) + str_size))};
  if (!srvs) {
    if (res) {
      *res = mkres(TSC_STATUS_mem_alloc);
    }
    return {};
  }
  const std::span span{srvs.get(), num_srvs};
  auto cur_srv{span.begin()};
  for (auto cur_str{reinterpret_cast<char *>(std::to_address(span.end()))};
       const auto &ent : serverlist_arr) {
    const auto &endpoint{ent["endpoint"]};
    const std::string_view view{endpoint.GetString(),
                                endpoint.GetStringLength()};
    const auto colon_pos{view.find(':')};
    std::uint16_t port;
    if (std::from_chars(&view[colon_pos + 1], view.end(), port).ec !=
        std::errc{}) {
      if (res) {
        *res = mkres(TSC_STATUS_invalid_data);
      }
      return {};
    }
    const auto wtd_load{ent.FindMember("wtd_load")};
    if (wtd_load == ent.MemberEnd() || !wtd_load->value.IsFloat()) {
      if (res) {
        *res = mkres(TSC_STATUS_invalid_data);
      }
      return {};
    }
    *cur_srv++ = {.hostname = cur_str,
                  .port = port,
                  .wtd_load = wtd_load->value.GetFloat()};
    cur_str = std::ranges::copy_n(view.data(), colon_pos, cur_str).out;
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
  // This string copy also provides a mutable buffer for in-situ Base64
  //    decoding and JSON parsing
  std::string token_str{token};
  // The token should contain 3 Base64 strings separated by a dot, we need the
  //    second one
  if (std::ranges::count(token_str, '.') != 2) {
    return false;
  }
  const auto start_pos{token_str.find('.') + 1};
  const int json_len{tsci_u_base64_decode(
      &token_str[start_pos], token_str.rfind('.') - start_pos,
      reinterpret_cast<unsigned char *>(token_str.data()))};
  token_str[json_len] = '\0'; // Null terminator required for in-situ parsing
  rapidjson::Document doc;
  doc.ParseInsitu<rapidjson::kParseStopWhenDoneFlag>(token_str.data());
  if (doc.HasParseError() || !doc.IsObject()) {
    return false;
  }
  const auto sub{doc.FindMember("sub")};
  if (sub == doc.MemberEnd() || !sub->value.IsString()) {
    return false;
  }
  if (const std::string_view view{sub->value.GetString(),
                                  sub->value.GetStringLength()};
      std::from_chars(view.begin(), view.end(), info->steam_id).ec !=
      std::errc{}) {
    return false;
  }
  const auto exp{doc.FindMember("exp")};
  if (exp == doc.MemberEnd() || !exp->value.IsUint64()) {
    return false;
  }
  info->expires = exp->value.GetUint64();
  const auto per{doc.FindMember("per")};
  if (per == doc.MemberEnd() || !per->value.IsInt()) {
    return false;
  }
  info->renewable = per->value.GetInt() == 1;
  return true;
}

} // extern "C"
