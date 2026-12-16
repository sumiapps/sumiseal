// User-facing sizes use decimal units (KB / MB / GB = 1000-based), the same on the website and in the offline decryptor.
// bytes(): nearest rounding, for sizes that are shown as information.
// bytesUp(): rounds UP to 2 decimals, for rejected sizes, so a rejected size can never read as at or under the stated limit.
// Both roll over to the next unit when the rounded value reaches 1000 (999,999,999 B reads 1.00 GB, not 1000.00 MB).
const UNITS = [[1, 'B'], [1e3, 'KB'], [1e6, 'MB'], [1e9, 'GB']];

function format(n, round) {
  let i = n >= 1e9 ? 3 : n >= 1e6 ? 2 : n >= 1e3 ? 1 : 0;
  if (i === 0) return n + ' B';
  let v = round(n / UNITS[i][0] * 100) / 100;
  if (v >= 1000 && i < 3) {
    i += 1;
    v = round(n / UNITS[i][0] * 100) / 100;
  }
  return v.toFixed(2) + ' ' + UNITS[i][1];
}

export const bytes = n => format(n, Math.round);
export const bytesUp = n => format(n, x => Math.ceil(x - 1e-9));
