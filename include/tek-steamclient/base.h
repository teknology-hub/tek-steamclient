//===-- base.h - basic TEK Steam Client library declarations --------------===//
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
/// Declarations of TEK Steam Client's basic macros, types, library context and
///    cache APIs.
///
//===----------------------------------------------------------------------===//
#pragma once

#include <stddef.h>
#include <stdint.h>

//===-- Compiler macros ---------------------------------------------------===//

#ifdef __clang__

#if __clang_major__ >= 21
#define TSC_MALLOC_ATTR(destructor) [[gnu::malloc(destructor)]]
#else // __clang_major__ >= 21
#define TSC_MALLOC_ATTR(destructor)
#endif // __clang_major__ >= 21 else

#else // def __clang__

#define TSC_MALLOC_ATTR(destructor) [[gnu::malloc(destructor)]]

// Clang nullability attributes are replaced with mock macros for other
//    compilers.

#ifndef _Nullable
#define _Nullable
#endif // ndef _Nullable
#ifndef _Nonnull
#define _Nonnull
#endif // ndef _Nonnull
#ifndef _Null_unspecified
#define _Null_unspecified
#endif // ndef _Null_unspecified

#endif // def __clang__ else

// Public API attribute.
#if defined(_WIN32) && !defined(TSC_STATIC)

// Use DLL exports/imports.
#ifdef TSC_EXPORT
#define TSC_API dllexport
#else // def TSC_EXPORT
#define TSC_API dllimport
#endif // def TSC_EXPORT else

#else // defined(_WIN32) && !defined(TSC_STATIC)
#define TSC_API visibility("default")
#endif // defined(_WIN32) && !defined(TSC_STATIC) else

//===-- Common types ------------------------------------------------------===//

/// AES-256 key type used for depot decryption keys.
typedef struct tsc_aes256_key tsc_aes256_key;
/// @copydoc tsc_aes256_key
struct tsc_aes256_key {
  alignas(uintptr_t) unsigned char data[32];
};

/// Steam content item identifier.
typedef struct tsc_item_id tsc_item_id;
/// @copydoc tsc_item_id
struct tsc_item_id {
  /// ID of a Steam application.
  uint32_t app_id;
  /// ID of a content depot.
  uint32_t depot_id;
  /// ID of a Steam Workshop item, must be `0` unless @ref depot_id identifies a
  ///    Workshop depot.
  uint64_t ws_item_id;
};

/// Opaque TEK Steam Client library context.
///
/// This context manages WebSocket connections for CM clients and provides
///    access to caches.
typedef struct tsc_lib_ctx tsc_lib_ctx;

/// TEK Steam Client result/error structure.
typedef struct tsc_res tsc_res;

//===-- Cache types -------------------------------------------------------===//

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

/// Get the version of TEK Steam Client library.
///
/// @return Pointer to the statically allocated null-terminated version string.
///    TEK Steam Client versions follow SemVer specification.
[[gnu::TSC_API, gnu::const,
  gnu::returns_nonnull]] const char *_Nonnull tsc_version(void);

//===--- Library context create/destroy ----------------------------------===//

/// Destroy a TEK Steam Client library context.
///
/// @param lib
///    Pointer to the library context to destroy.
[[gnu::TSC_API, gnu::nonnull(1), clang::ownership_takes(tsc_lib_ctx, 1)]]
void tsc_lib_destroy(tsc_lib_ctx *_Nonnull lib);

/// Create a TEK Steam Client library context.
///
/// Not safe to call inside `DllMain`.
///
/// @param cache
///    Optional pointer to an `sqlite3` handle to use for caching. If `nullptr`
///    is passed, the function will create/open a database at
///    `$XDG_CACHE_HOME/tek-steamclient/cache.sqlite3`
///    (`/var/cache/tek-steamclient/cache.sqlite3` for root user if
///    `$XDG_CACHE_HOME` is not set) on Unix-like systems, and
///    `%appdata%\tek-steamclient\cache.sqlite3` on Windows systems.
/// @param loop
///    Optional pointer to a `uv_loop_t` to use for WebSocket connection
///    processing. If `nullptr` is passed, the function will create a loop
///    internally as well as a thread to run it on. If you provide it instead,
///    make sure to keep it running, otherwise CM clients may experience
///    connection losses.
/// @param [out] res
///    Optional address of variable that receives the result of operation.
/// @return Pointer to the created library context that can be passed to other
///    functions. It must be destroyed with @ref tsc_lib_destroy after use.
///    On failure, `nullptr` is returned, and @p res receives the error
///    description.
[[gnu::TSC_API, gnu::access(write_only, 3),
  clang::ownership_returns(tsc_lib_ctx)]] TSC_MALLOC_ATTR(tsc_lib_destroy)
    tsc_lib_ctx *_Nullable tsc_lib_create(void *_Nullable cache,
                                          void *_Nullable loop,
                                          tsc_res *_Nullable res);

//===--- Cache management -------------------------------------------------===//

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
