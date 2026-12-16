// how much can PAX-TAR packaging add on top of the selected content?
// Compares the margin between the public content limit and the internal hard cap with the worst-case per-file overhead.
import { policy, tarEntrySize, TAR_END } from '../app/src/limits.js'
import { TAR_MAX_ENTRIES, TAR_MAX_PATH_BYTES } from '../core/constants.js'

// Worst case per file: data padded by 511 bytes (size = 1 mod 512), plus the PAX header block when the name needs one.
const classes = [
  ['ASCII name <= 100 B (no PAX block)', 'a'.repeat(100)],
  ['non-ASCII short name (PAX block)', '檔'.repeat(10)],
  ['ASCII name 101 B (PAX block)', 'a'.repeat(101)],
  ['longest allowed path, ' + TAR_MAX_PATH_BYTES + ' B (PAX block)', 'a'.repeat(TAR_MAX_PATH_BYTES)],
]
const rows = []
for (const [label, mobile, picker] of [['desktop Blob', false, false], ['mobile', true, false], ['desktop streaming', false, true]]) {
  const pol = policy(mobile, picker)
  const margin = pol.hard - pol.content
  console.log('\n== ' + label + ': content limit ' + pol.content + ' B, internal hard cap ' + pol.hard + ' B, margin ' + margin + ' B (' + (margin / 1e6).toFixed(2) + ' MB)')
  for (const [name, path] of classes) {
    const worst = tarEntrySize(path, 1) - 1 // size 1: 512 header + 511 padding + PAX
    const maxFiles = Math.floor((margin - TAR_END) / worst)
    const atMax = TAR_MAX_ENTRIES * worst + TAR_END
    console.log('  ' + name.padEnd(48) + ' worst overhead/file ' + String(worst).padStart(5) + ' B | ' + (maxFiles >= TAR_MAX_ENTRIES ? 'safe for all ' + TAR_MAX_ENTRIES + ' files (max total overhead ' + atMax + ' B)' : 'FAILS above ' + maxFiles + ' files (' + TAR_MAX_ENTRIES + ' files would add ' + atMax + ' B)'))
  }
}
