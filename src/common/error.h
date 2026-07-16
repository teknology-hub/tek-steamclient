//===-- error.h - error creation helpers ----------------------------------===//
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
/// Helper functions for creating @ref tsc_res objects.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/res.h"

#include <stdlib.h>

/// Create a basic @ref tsc_res for specified error code.
///
/// @param errc
///    Error code to create error object for.
/// @return A @ref tsc_res for specified error code.
[[gnu::nothrow, gnu::const]]
static inline tsc_res tsc_mkres_basic(tsc_status errc) {
  return
#ifdef __cplusplus
      {.status{.type = TSC_RES_TYPE_status, .status = errc}, .inner{}};
#else  // def __cplusplus
      (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = errc}};
#endif // def __cplusplus else
}

/// Create a @ref tsc_res object indicating success.
/// @return A @ref tsc_res indicating success.
[[gnu::nothrow, gnu::const]]
static inline tsc_res tsc_mkres_ok(void) {
  return tsc_mkres_basic(TSC_STATUS_ok);
}

/// Create a compound @ref tsc_res.
///
/// @param prim
///    Primary error code.
/// @param aux
///    Auxiliary error code.
/// @return A @ref tsc_res for specified error codes.
[[gnu::nothrow]]
static inline tsc_res tsc_mkres_sub(tsc_status prim, tsc_status aux) {
  tsc_res *inner = (tsc_res *)malloc(sizeof *inner);
  if (inner) {
    *inner = tsc_mkres_basic(aux);
  }
  return
#ifdef __cplusplus
      {.status{.type = TSC_RES_TYPE_status, .status = prim}, .inner = inner};
#else  // def __cplusplus
      (tsc_res){.status = {.type = TSC_RES_TYPE_status, .status = prim},
                .inner = inner};
#endif // def __cplusplus else
}
