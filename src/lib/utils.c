//===-- utils.c - utility functions implementation ------------------------===//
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
/// Implementation of utility functions declared in @ref utils.h.
///
//===----------------------------------------------------------------------===//
#include "utils.h"

void tsci_u_sha1_to_str(const unsigned char hash[static 20],
                        char str[static 40]) {
  [[gnu::nonstring]] static const char hex_digits[16] = "0123456789ABCDEF";
  // Unrolled loop
  str[0] = hex_digits[hash[0] >> 4];
  str[1] = hex_digits[hash[0] & 0xF];
  str[2] = hex_digits[hash[1] >> 4];
  str[3] = hex_digits[hash[1] & 0xF];
  str[4] = hex_digits[hash[2] >> 4];
  str[5] = hex_digits[hash[2] & 0xF];
  str[6] = hex_digits[hash[3] >> 4];
  str[7] = hex_digits[hash[3] & 0xF];
  str[8] = hex_digits[hash[4] >> 4];
  str[9] = hex_digits[hash[4] & 0xF];
  str[10] = hex_digits[hash[5] >> 4];
  str[11] = hex_digits[hash[5] & 0xF];
  str[12] = hex_digits[hash[6] >> 4];
  str[13] = hex_digits[hash[6] & 0xF];
  str[14] = hex_digits[hash[7] >> 4];
  str[15] = hex_digits[hash[7] & 0xF];
  str[16] = hex_digits[hash[8] >> 4];
  str[17] = hex_digits[hash[8] & 0xF];
  str[18] = hex_digits[hash[9] >> 4];
  str[19] = hex_digits[hash[9] & 0xF];
  str[20] = hex_digits[hash[10] >> 4];
  str[21] = hex_digits[hash[10] & 0xF];
  str[22] = hex_digits[hash[11] >> 4];
  str[23] = hex_digits[hash[11] & 0xF];
  str[24] = hex_digits[hash[12] >> 4];
  str[25] = hex_digits[hash[12] & 0xF];
  str[26] = hex_digits[hash[13] >> 4];
  str[27] = hex_digits[hash[13] & 0xF];
  str[28] = hex_digits[hash[14] >> 4];
  str[29] = hex_digits[hash[14] & 0xF];
  str[30] = hex_digits[hash[15] >> 4];
  str[31] = hex_digits[hash[15] & 0xF];
  str[32] = hex_digits[hash[16] >> 4];
  str[33] = hex_digits[hash[16] & 0xF];
  str[34] = hex_digits[hash[17] >> 4];
  str[35] = hex_digits[hash[17] & 0xF];
  str[36] = hex_digits[hash[18] >> 4];
  str[37] = hex_digits[hash[18] & 0xF];
  str[38] = hex_digits[hash[19] >> 4];
  str[39] = hex_digits[hash[19] & 0xF];
}
