//===-- mkres.hpp - result creation helpers (C++) -------------------------===//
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
/// Helper C++ functions for creating @ref tsc_res objects.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/res.h"

namespace tek::steamclient {

/// Create a @ref tsc_res instance for specified status code.
///
/// @param status
///    Status code to create result instance for.
static constexpr tsc_res mkres(tsc_status status) noexcept {
  return {.status{.type = TSC_RES_TYPE_status, .status = status}, .inner{}};
}

/// Create a @ref tsc_res instance indicating success.
static constexpr tsc_res mkres() noexcept { return mkres(TSC_STATUS_ok); }

} // namespace tek::steamclient
