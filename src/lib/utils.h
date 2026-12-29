//===-- utils.h - utility function declarations ---------------------------===//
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
/// Declarations of small utility functions that may be used anywhere in the
///    project.
///
//===----------------------------------------------------------------------===//
#pragma once

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Convert a SHA-1 hash to a string.
///
/// @param [in] hash
///    Pointer to the SHA-1 hash to convert.
/// @param [out] str
///    Pointer to the buffer that receives the resulting string (without
///    terminating null character).
[[gnu::visibility("internal"), gnu::nonnull(1, 2)]]
void tsci_u_sha1_to_str(const unsigned char hash[static 20],
                        char str[static 40]);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
