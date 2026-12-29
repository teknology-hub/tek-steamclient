//===-- print_err.c - tek-steamclient error printing ----------------------===//
//
// Copyright (c) 2025-2026 Nuclearist <nuclearist@teknology-hub.com>
// Part of tek-steamclient, under the GNU General Public License v3.0 or later
// See https://github.com/teknology-hub/tek-steamclient/blob/main/COPYING for
//    license information.
// SPDX-License-Identifier: GPL-3.0-or-later
//
//===----------------------------------------------------------------------===//
///
/// @file
/// Implementation @ref tscl_print_err.
///
//===----------------------------------------------------------------------===//
#include "common.h"

#include "os.h"
#include "tek-steamclient/res.h"

#include <stdio.h>
#include <stdlib.h>

static void tscp_print_err(const tsc_res *res) {
  tsc_res_msgs msgs;
  tsc_res_msgs_get(res, &msgs);
  fprintf(stderr, tsc_gettext("  Error type: (%u) %s\n"), res->type,
          msgs.type_msg);
  switch (res->type) {
  case TSC_RES_TYPE_status:
    fprintf(stderr, tsc_gettext("  Status code: (%u) %s\n"), res->status.status,
            msgs.status);
    break;
  case TSC_RES_TYPE_os:
    fprintf(stderr, tsc_gettext("  OS error code: (%u) %s\n"), res->os.errc,
            msgs.errc);
    if (res->os.io_type != TSC_IO_TYPE_none) {
      fprintf(stderr, tsc_gettext("  I/O operation type: (%u) %s\n"),
              res->os.io_type, msgs.io_type);
    }
    if (res->os.path) {
      fputs(tsc_gettext("  Path: "), stderr);
      fprintf(stderr, "%" TSCL_OS_PRI_str "\n", res->os.path);
    }
    break;
  case TSC_RES_TYPE_sqlite:
    fprintf(stderr, tsc_gettext("  SQLite error code: (%u) %s\n"),
            res->sqlite.errc, msgs.errc);
    if (res->sqlite.db_path) {
      fprintf(stderr, tsc_gettext("  Database file path: %s\n"),
              res->sqlite.db_path);
    }
    break;
  case TSC_RES_TYPE_uv:
    fprintf(stderr, tsc_gettext("  libuv error code: (%u) %s\n"), res->uv.errc,
            msgs.errc);
    break;
  case TSC_RES_TYPE_ws:
    fprintf(stderr, tsc_gettext("  WebSocket close code: (%hu) %s\n"),
            res->ws.close_code, msgs.close_code);
    if (res->ws.srv_url) {
      fprintf(stderr, tsc_gettext("  Server endpoint URL: %s\n"),
              res->ws.srv_url);
    }
    break;
  case TSC_RES_TYPE_cm:
    fprintf(stderr, tsc_gettext("  EResult value: (%u) %s\n"), res->cm.eresult,
            msgs.eresult);
    break;
  case TSC_RES_TYPE_curle:
    fprintf(stderr, tsc_gettext("  curl-easy error core: (%u) %s\n"),
            res->curle.errc, msgs.errc);
    if (res->curle.http_status) {
      fprintf(stderr, tsc_gettext("  HTTP status code: %d\n"), res->curle.http_status);
    }
    if (res->curle.url) {
      fprintf(stderr, tsc_gettext("  URL: %s\n"), res->curle.url);
    }
    break;
  case TSC_RES_TYPE_curlm:
    fprintf(stderr, tsc_gettext("  curl-multi error core: (%u) %s\n"),
            res->curlm.errc, msgs.errc);
    break;
  case TSC_RES_TYPE_curlu:
    fprintf(stderr, tsc_gettext("  curl-url error core: (%u) %s\n"),
            res->curlu.errc, msgs.errc);
    break;
  default:
  }
  tsc_res_msgs_release(&msgs);
}

void tscl_print_err(const tsc_res *err) {
  fputs(tsc_gettext("An error has occurred:\n"), stderr);
  tscp_print_err(err);
  if (err->inner) {
    fputs(tsc_gettext("Inner error:\n"), stderr);
    tscp_print_err(err->inner);
    free(err->inner);
  }
}
