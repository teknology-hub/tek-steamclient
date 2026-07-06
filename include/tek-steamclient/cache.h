//===-- cache.h - TEK Steam Client cache API ------------------------------===//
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
/// Declarations of types and functions for managing tek-steamclient's library
///    cache.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "base.h"

#include <stddef.h>
#include <stdint.h>

//===-- Types -------------------------------------------------------------===//

/// Data for @ref tsc_cache_dk_get_n.
typedef struct tsc_cache_dk_ptrs tsc_cache_dk_ptrs;
/// @copydoc tsc_cache_dk_ptrs
struct tsc_cache_dk_ptrs {
  /// Number of elements provided in @ref depot_ids, as well as the number of
  ///    elements that buffers provided via @ref keys and @ref found must be
  ///    able to hold.
  /// If `SIZE_MAX` is specified, the function will instead on success set it to
  ///    the total number of keys present in the cache, allocate @ref depot_ids
  ///    and @ref keys via `malloc`, and write all cache contents to them; it's
  ///    user's responsibility to free them via `free` after use. @ref found
  ///    will be ignored.
  size_t n;
  /// Pointer to the array of IDs of depots to get decryption keys for.
  const uint32_t *_Nullable depot_ids;
  /// Pointer to the array that receives decryption keys corresponding to
  ///    @ref depot_ids if found in the cache.
  tsc_aes256_key *_Nullable keys;
  /// Pointer to the array that receives values indicating whether key for
  ///    corresponding depot ID was found in the cache.
  bool *_Nullable found;
};

/// Data for @ref tsc_cache_pat_get_n.
typedef struct tsc_cache_pat_ptrs tsc_cache_pat_ptrs;
/// @copydoc tsc_cache_pat_ptrs
struct tsc_cache_pat_ptrs {
  /// Number of elements provided in @ref app_ids, as well as the number of
  ///    elements that buffers provided via @ref tokens and @ref found must be
  ///    able to hold.
  /// If `SIZE_MAX` is specified, the function will instead on success set it to
  ///    the total number of tokens present in the cache, allocate @ref app_ids
  ///    and @ref tokens via `malloc`, and write all cache contents to them;
  ///    it's user's responsibility to free them via `free` after use.
  ///    @ref found will be ignored.
  size_t n;
  /// Pointer to the array of IDs of applications to get PICS access tokens for.
  const uint32_t *_Nullable app_ids;
  /// Pointer to the array that receives PICS access tokens corresponding to
  ///    @ref app_ids if found in the cache.
  uint64_t *_Nullable tokens;
  /// Pointer to the array that receives values indicating whether token for
  ///    corresponding application ID was found in the cache.
  bool *_Nullable found;
};

//===-- Functions ---------------------------------------------------------===//

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Add decryption keys for specified depots to library context's cache. Keys
///    that are already present in the cache will not be overwritten.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param n
///    Number of elements provided in @p depot_ids and @p keys.
/// @param [in] depot_ids
///    Pointer to the array of IDs of depots to add decryption keys for. Can be
///    `nullptr` only when @p n is zero.
/// @param [in] keys
///    Pointer to the array of decryption keys to add. i'th key in this array is
///    assigned to i'th depot ID from @p depot_ids. Can be `nullptr` only when
///    @p n is zero.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(read_only, 3, 2),
  gnu::access(read_only, 4, 2)]]
bool tsc_cache_dk_add(tsc_lib_ctx *_Nonnull lib, size_t n,
                      const uint32_t *_Nullable depot_ids,
                      const tsc_aes256_key *_Nullable keys);

/// Clear library context's depot decryption key cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1)]]
bool tsc_cache_dk_clear(tsc_lib_ctx *_Nonnull lib);

/// Delete decryption keys for specified depots from library context's cache.
///    Depot IDs not present in the cache are ignored.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param n
///    Number of elements provided in @p depot_ids.
/// @param [in] depot_ids
///    Pointer to the array of IDs of depots to delete decryption keys for. Can
///    be `nullptr` only when @p n is zero.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(read_only, 3, 2)]]
bool tsc_cache_dk_del(tsc_lib_ctx *_Nonnull lib, size_t n,
                      const uint32_t *_Nullable depot_ids);

/// Get decryption key for specified depot from library context's cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param depot_id
///    ID of the depot to get decryption key for.
/// @param [out] key
///    Address of variable that on success receives decryption key for the
///    depot.
/// @return Value indicating whether the key was found in the cache.
[[gnu::TSC_API, gnu::nonnull(1, 3), gnu::access(write_only, 3)]]
bool tsc_cache_dk_get(tsc_lib_ctx *_Nonnull lib, uint32_t depot_id,
                      tsc_aes256_key *_Nonnull key);

/// Get decryption keys for specified depots from library context's cache, or
///    all depot IDs and decryption keys present in the cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param [in, out] ptrs
///    Pointer to the structure providing input/output parameters.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1, 2), gnu::access(read_write 2)]]
bool tsc_cache_dk_get_n(tsc_lib_ctx *_Nonnull lib,
                        tsc_cache_dk_ptrs *_Nonnull ptrs);

/// Add PICS access tokens for specified applications to library context's
///    cache. Tokens that are already present in the cache will not be
///    overwritten.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param n
///    Number of elements provided in @p app_ids and @p tokens.
/// @param [in] app_ids
///    Pointer to the array of IDs of applications to add PICS access tokens
///    for. Can be `nullptr` only when @p n is zero.
/// @param [in] tokens
///    Pointer to the array of PICS access tokens to add. i'th token in this
///    array is assigned to i'th application ID from @p app_ids. Can be
///    `nullptr` only when @p n is zero.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(read_only, 3, 2),
  gnu::access(read_only, 4, 2)]]
bool tsc_cache_pat_add(tsc_lib_ctx *_Nonnull lib, size_t n,
                       const uint32_t *_Nullable app_ids,
                       const uint64_t *_Nullable tokens);

/// Clear library context's PICS access token cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1)]]
bool tsc_cache_pat_clear(tsc_lib_ctx *_Nonnull lib);

/// Delete PICS access tokens for specified applications from library context's
///    cache. Application IDs not present in the cache are ignored.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param n
///    Number of elements provided in @p app_ids.
/// @param [in] app_ids
///    Pointer to the array of IDs of applications to delete PICS access tokens
///    for. Can be `nullptr` only when @p n is zero.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(read_only, 3, 2)]]
bool tsc_cache_pat_del(tsc_lib_ctx *_Nonnull lib, size_t n,
                       const uint32_t *_Nullable app_ids);

/// Get PICS access token for specified application from library context's
///    cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param app_id
///    ID of the application to get PICS access token for.
/// @param [out] token
///    Address of variable that on success receives PICS access token for the
///    application.
/// @return Value indicating whether the key was found in the cache.
[[gnu::TSC_API, gnu::nonnull(1, 3), gnu::access(write_only, 3)]]
bool tsc_cache_pat_get(tsc_lib_ctx *_Nonnull lib, uint32_t app_id,
                       uint64_t *_Nonnull token);

/// Get PICS access tokens for specified applications from library context's
///    cache, or all application IDs and PICS access tokens present in the
///    cache.
///
/// @param lib
///    Pointer to the library context to work with.
/// @param [in, out] ptrs
///    Pointer to the structure providing input/output parameters.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1, 2), gnu::access(read_write 2)]]
bool tsc_cache_pat_get_n(tsc_lib_ctx *_Nonnull lib,
                         tsc_cache_pat_ptrs *_Nonnull ptrs);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
