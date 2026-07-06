//===-- lib_ctx_accessors.h - library context C accessor declarations -----===//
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
/// Declarations of accessor functions that C code can use to access some of
///    `tsc_lib_ctx`'s fields.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/base.h"

#include <sqlite3.h>
#include <stdatomic.h> // IWYU pragma: keep

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Get library context's cache database handle.
///
/// @param lib
///    Pointer to the library context to get member of.
/// @return @p lib's cache database handle.
[[gnu::visibility("internal"), gnu::nonnull(1), gnu::returns_nonnull]] sqlite3
    *_Nonnull tsci_lib_get_cache(tsc_lib_ctx *_Nonnull lib);

/// Get pointer to library context's cache database transaction futex.
///
/// @param lib
///    Pointer to the library context to get member of.
/// @return @p lib's cache database handle.
[[gnu::visibility("internal"), gnu::const, gnu::nonnull(1),
  gnu::returns_nonnull]] _Atomic(uint32_t)
    *_Nonnull tsci_lib_get_cache_ftx(tsc_lib_ctx *_Nonnull lib);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
