// The picture of the house is public: everyone who opens the site gets it. A photo from a phone
// says where it was taken (GPS in its EXIF data, sometimes again in XMP), which would give away
// where the house is. Here that goes: the GPS entries are blanked and XMP is left out. The rest
// stays as it is, the way the photo is turned (Orientation) included, so it still lines up.
// Only JPEG carries this from a phone; other pictures pass unchanged.

const EXIF = 'Exif\0\0';
const XMP = 'http://ns.adobe.com/xap/1.0/\0';
const GPS_IFD = 0x8825;
/** Bytes per value of each TIFF type (1 BYTE … 12 DOUBLE). */
const TYPE_SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

const startsWith = (b: Uint8Array, at: number, text: string) => {
  if (at + text.length > b.length) return false;
  for (let i = 0; i < text.length; i++) if (b[at + i] !== text.charCodeAt(i)) return false;
  return true;
};

/** The picture without where it was taken: the same bytes when there is nothing to take out. */
export function withoutLocation(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return bytes;
  const keep: [number, number][] = [];
  let out: Uint8Array | null = null;
  let at = 2;
  let from = 0;
  while (at + 4 <= bytes.length && bytes[at] === 0xff) {
    const marker = bytes[at + 1];
    // Start of the picture's data: no more segments with metadata.
    if (marker === 0xda || marker === 0xd9) break;
    // Fill bytes and markers without a length.
    if (marker === 0xff) {
      at++;
      continue;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      at += 2;
      continue;
    }
    const len = (bytes[at + 2] << 8) | bytes[at + 3];
    if (len < 2 || at + 2 + len > bytes.length) break;
    const data = at + 4;
    if (marker === 0xe1 && startsWith(bytes, data, XMP)) {
      // XMP: left out.
      keep.push([from, at]);
      from = at + 2 + len;
    } else if (marker === 0xe1 && startsWith(bytes, data, EXIF) && blankGps(bytes, data + EXIF.length, at + 2 + len, true)) {
      out ??= Uint8Array.from(bytes);
      blankGps(out, data + EXIF.length, at + 2 + len);
    }
    at += 2 + len;
  }
  const src = out ?? bytes;
  if (!keep.length) return src;
  keep.push([from, src.length]);
  const size = keep.reduce((n, [a, b]) => n + b - a, 0);
  const result = new Uint8Array(size);
  let k = 0;
  for (const [a, b] of keep) {
    result.set(src.subarray(a, b), k);
    k += b - a;
  }
  return result;
}

/**
 * Blanks the GPS entries of the EXIF data (a TIFF structure from `tiff` to `end`), in place.
 * True when there were some. `look`: only says whether there are, changing nothing.
 */
function blankGps(b: Uint8Array, tiff: number, end: number, look = false): boolean {
  if (tiff + 8 > end) return false;
  const little = b[tiff] === 0x49 && b[tiff + 1] === 0x49;
  if (!little && !(b[tiff] === 0x4d && b[tiff + 1] === 0x4d)) return false;
  const u16 = (o: number) => (little ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1]);
  const u32 = (o: number) => (little ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 2 ** 24 : ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) + b[o] * 2 ** 24);
  const inside = (o: number, n: number) => o >= tiff && o + n <= end;
  const ifd0 = tiff + u32(tiff + 4);
  if (!inside(ifd0, 2)) return false;
  const n0 = u16(ifd0);
  for (let i = 0; i < n0; i++) {
    const e = ifd0 + 2 + i * 12;
    if (!inside(e, 12) || u16(e) !== GPS_IFD) continue;
    const gps = tiff + u32(e + 8);
    if (!inside(gps, 2)) return false;
    const n = u16(gps);
    if (look || !n) return n > 0;
    for (let j = 0; j < n; j++) {
      const g = gps + 2 + j * 12;
      if (!inside(g, 12)) break;
      const size = (TYPE_SIZE[u16(g + 2)] ?? 1) * u32(g + 4);
      // A value of more than four bytes is elsewhere: blank it there.
      if (size > 4) {
        const v = tiff + u32(g + 8);
        if (inside(v, size)) b.fill(0, v, v + size);
      }
      b.fill(0, g, g + 12);
    }
    // No GPS entries left.
    b[gps] = 0;
    b[gps + 1] = 0;
    return true;
  }
  return false;
}
