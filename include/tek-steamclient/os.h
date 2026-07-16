//===-- os.h - OS-specific types ------------------------------------------===//
//
// Copyright (c) 2025-2026 Nuclearist <nuclearist@teknology-hub.com>,
//    ksagameng2 <fordealisbad@gmail.com>
// Part of tek-steamclient, under the GNU General Public License v3.0 or later
// See https://github.com/teknology-hub/tek-steamclient/blob/main/COPYING for
//    license information.
// SPDX-License-Identifier: GPL-3.0-or-later
//
//===----------------------------------------------------------------------===//
///
/// @file
/// Declarations of types that vary across different operating systems.
///
//===----------------------------------------------------------------------===//
#pragma once

#ifdef _WIN32
// Windows-specific declarations

#include "base.h"

#ifdef TSC_IMPL
// Include windows.h with API set reduced as much as possible
#ifdef _WIN32_WINNT
#undef _WIN32_WINNT
#endif
#define _WIN32_WINNT 0xA000
#include <sdkddkver.h>
#define WIN32_LEAN_AND_MEAN
#define NOGDICAPMASKS
#define NOVIRTUALKEYCODES
#define NOWINSTYLES
#define NOSYSMETRICS
#define NOMENUS
#define NOICONS
#define NOKEYSTATES
#define NOSYSCOMMANDS
#define NORASTEROPS
#define OEMRESOURCE
#define NOATOM
#define NOCLIPBOARD
#define NOCOLOR
#define NODRAWTEXT
#define NOGDI
#define NOKERNEL
#define NOMEMMGR
#define NOMETAFILE
#define NOOPENFILE
#define NOSCROLL
#define NOSERVICE
#define NOSOUND
#define NOTEXTMETRIC
#define NOWH
#define NOWINOFFSETS
#define NOCOMM
#define NOKANJI
#define NOHELP
#define NOPROFILER
#define NODEFERWINDOWPOS
#define NOMCX
#endif // def TSC_IMPL
#include <windows.h>

/// OS pathname character type.
typedef WCHAR tsc_os_char;
/// OS error code type.
typedef DWORD tsc_os_errc;
/// OS file/resource handle type.
typedef _Null_unspecified HANDLE tsc_os_handle;
/// @def TSC_OS_STR
/// Make a string literal for @ref tsc_os_char string.
#define TSC_OS_STR(str) L##str

#ifndef TSC_STATIC

/// If library was built with localization support, extract localization files
///    to specified directory and use them.
///
/// This will also call `setlocale` to use OS current locale.
///
/// @param [in] path
///    Path to the directory where a directory structure similar to Unix'
///    `/usr/locale` will be created at, as a null-terminated string.
[[gnu::TSC_API, gnu::nonnull(1), gnu::null_terminated_string_arg(1)]]
void tsc_load_locale(const tsc_os_char *_Nonnull path);

#endif // ndef TSC_STATIC

#elif defined(__linux__) || defined(__APPLE__) // def _WIN32
// Linux/MacOS-specific declarations

/// OS pathname character type.
typedef char tsc_os_char;
/// OS error code type.
typedef int tsc_os_errc;
/// OS file/resource handle type.
typedef int tsc_os_handle;
/// @def TSC_OS_STR
/// Make a string literal for @ref tsc_os_char string.
#define TSC_OS_STR(str) str

#else // def _WIN32 elif defined(__linux__) || defined(__APPLE__)

#error Unsupported target OS. Only Windows (_WIN32), Linux (__linux__) and \
  MacOS (__APPLE__) are supported.

#endif // def _WIN32 elif defined(__linux__) || defined(__APPLE__) else
