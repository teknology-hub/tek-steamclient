//===-- mkres.h - result creation helpers ---------------------------------===//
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
/// Helper C functions for creating @ref tsc_res objects.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/res.h"

#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/// Create a @ref tsc_res instance for specified status code.
///
/// @param status
///    Status code to create result instance for.
[[gnu::const]]
static inline tsc_res tsc_mkres_status(tsc_status status) {
  return (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = status}};
}

/// Create a @ref tsc_res instance indicating success.
[[gnu::const]]
static inline tsc_res tsc_mkres_ok(void) {
  return tsc_mkres_status(TSC_STATUS_ok);
}

/// Create a @ref tsc_res instance for specified libcurl-easy error.
///
/// @param status
///    Status code that will be contained in the outher result structure.
/// @param code
///    libcurl-easy error code.
/// @param curl
///    Optional curl easy handle that may be used to provide HTTP status code
///    and URL.
static inline tsc_res tsc_mkres_curle(tsc_status status, CURLcode code,
                                      CURL *_Nullable curl) {
  long http_status = 0;
  char *url = nullptr;
  if (curl) {
    if (code == CURLE_HTTP_RETURNED_ERROR) {
      curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    }
    curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &url);
  }
  auto const url_size = url ? strlen(url) + 1 : 0;
  tsc_res *const inner = malloc(sizeof *inner + url_size);
  if (inner) {
    auto const url_buf = url_size ? (char *)&inner[1] : nullptr;
    if (url_buf) {
      memcpy(url_buf, url, url_size);
    }
    *inner = (tsc_res){.curle = {.type = TSC_RES_TYPE_curle,
                                 .errc = code,
                                 .http_status = http_status,
                                 .url = url_buf}};
  }
  return (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = status},
                   .inner = inner};
}

/// Create a @ref tsc_res instance for specified libcurl-multi error.
///
/// @param status
///    Status code that will be contained in the outher result structure.
/// @param errc
///    libcurl-multi error code.
static inline tsc_res tsc_mkres_curlm(tsc_status status, CURLMcode errc) {
  tsc_res *const inner = malloc(sizeof *inner);
  if (inner) {
    *inner = (tsc_res){.curlm = {.type = TSC_RES_TYPE_curlm, .errc = errc}};
  }
  return (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = status},
                   .inner = inner};
}

/// Create a @ref tsc_res instance for specified libcurl-url error.
///
/// @param code
///    libcurl-url error code.
[[gnu::const]]
static inline tsc_res tsc_mkres_curlu(CURLUcode code) {
  return (tsc_res){.curlu = {.type = TSC_RES_TYPE_curlu, .errc = code}};
}

/// Create a @ref tsc_res instance for specified SQLite error.
///
/// @param status
///    Status code that will be contained in the outher result structure.
/// @param errc
///    SQLite error code.
/// @param [in] db_path
///    Optional path to database file, as a null-terminated UTF-8 string.
[[gnu::null_terminated_string_arg(3)]]
static inline tsc_res tsc_mkres_sqlite(tsc_status status, int errc,
                                       const char *_Nullable db_path) {
  auto const path_size = db_path ? strlen(db_path) + 1 : 0;
  tsc_res *const inner = malloc(sizeof *inner + path_size);
  if (inner) {
    auto const path_buf = path_size ? (char *)&inner[1] : nullptr;
    if (path_buf) {
      memcpy(path_buf, db_path, path_size);
    }
    *inner = (tsc_res){.sqlite = {.type = TSC_RES_TYPE_sqlite,
                                  .errc = errc,
                                  .db_path = path_buf}};
  }
  return (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = status},
                   .inner = inner};
}

/// Create a @ref tsc_res instance for specified libuv error.
///
/// @param status
///    Status code that will be contained in the outher result structure.
/// @param errc
///    libuv error code.
static inline tsc_res tsc_mkres_uv(tsc_status status, int errc) {
  tsc_res *const inner = malloc(sizeof *inner);
  if (inner) {
    *inner = (tsc_res){.uv = {.type = TSC_RES_TYPE_uv, .errc = errc}};
  }
  return (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = status},
                   .inner = inner};
}
