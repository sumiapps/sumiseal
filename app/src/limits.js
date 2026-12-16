import { encodePaxRecord } from '../../core/tar.js'
import { bytes, bytesUp } from '../../core/size-format.js'

export { bytes, bytesUp }
export const MiB = 1048576
export const GiB = 1024 * MiB

// Public promise = total CONTENT (sum of the selected file sizes) in decimal bytes: content <= limit always passes.
// "hard" is the internal safety net on the packed (tar) size, in binary units. It is not shown to users.
// mobile internal hard cap on the packed size = 250,000,000 + the maximum tar overhead of 10,000 files
// (30,711,024 B, measured with the real packer: 10,000 one-byte files with 1,024-byte non-ASCII paths; see tools/tar_overhead_math.mjs).
export { MOBILE_TAR_OVERHEAD_MAX_BYTES as MOBILE_TAR_OVERHEAD_MAX, MOBILE_PACKED_MAX_BYTES } from '../../core/constants.js'
import { MOBILE_PACKED_MAX_BYTES } from '../../core/constants.js'
export const MAX_FILES = 10000 // = TAR_MAX_ENTRIES in core/constants.js
export function policy(mobile, picker) {
  return mobile ? { content: 250e6, hard: MOBILE_PACKED_MAX_BYTES, label: '250 MB' }
    : picker ? { content: 16e9, hard: 16 * GiB, label: '16 GB' }
    : { content: 1e9, hard: GiB, label: '1 GB' }
}

export const TAR_END = 1024
const padded = n => Math.ceil(n / 512) * 512

// Bytes one file adds to the PAX-TAR archive (header + data padding + optional PAX header for long/non-ASCII/huge entries).
// name is the normalized path. Same arithmetic as packTarStream; tests compare it with the real packer.
export function tarEntrySize(name, size) {
  let total = 512 + padded(size)
  const big = size > 0o77777777777
  // the packer decides on the UTF-8 BYTE length (> 100), not the character count
  if (big || new TextEncoder().encode(name).length > 100 || /[^\x00-\x7f]/.test(name)) {
    total += 512 + padded(encodePaxRecord('path', name).length + (big ? encodePaxRecord('size', String(size)).length : 0))
  }
  return total
}
