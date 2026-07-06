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
/// Declarations of TEK Steam Client's basic macros, types and library context
///    functions.
///
//===----------------------------------------------------------------------===//
#pragma once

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

//===-- Types -------------------------------------------------------------===//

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

//===-- Functions ---------------------------------------------------------===//

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Get the version of currently loaded TEK Steam Client library.
///
/// @return Pointer to the statically allocated null-terminated version string.
///    TEK Steam Client versions follow SemVer specification.
[[gnu::TSC_API, gnu::const,
  gnu::returns_nonnull]] const char *_Nonnull tsc_version(void);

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

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
