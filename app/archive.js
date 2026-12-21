// Read classic ZIP central-directory metadata. Never inflate data or follow paths.
function inspectZip(bytes, profile) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const word = p => view.getUint16(p, true);
  const dword = p => view.getUint32(p, true);
  const stop = reason => profile.notes.push('ZIP inventory unavailable. ' + reason);
  const first = Math.max(0, bytes.length - 65557);
  let end = bytes.length - 22;
  while (end >= first) {
    if (dword(end) === 0x06054b50 && end + 22 + word(end + 20) === bytes.length) break;
    end--;
  }
  if (end < first) return stop('No complete end record.');
  const count = word(end + 10), length = dword(end + 12), start = dword(end + 16);
  if (word(end + 4) || word(end + 6) || count !== word(end + 8)) return stop('Multi-part archive.');
  if (count === 65535 || length === 0xffffffff || start === 0xffffffff) return stop('ZIP64 archive.');
  if (count > 4096 || length > 4 * 1024 * 1024) return stop('Directory exceeds the inspection limit.');
  if (start + length !== end) return stop('Directory bounds are inconsistent.');

  const decoder = new TextDecoder();
  const names = new Set(), entries = [];
  let pos = start, expanded = 0, encrypted = 0, legacyNames = 0;
  for (let i = 0; i < count; i++) {
    if (pos + 46 > end || dword(pos) !== 0x02014b50) return stop('Invalid entry header.');
    const flags = word(pos + 8), packed = dword(pos + 20), size = dword(pos + 24);
    const nameSize = word(pos + 28);
    const next = pos + 46 + nameSize + word(pos + 30) + word(pos + 32);
    if (!nameSize || next > end || word(pos + 34)) return stop('Invalid entry bounds.');
    if ([packed, size, dword(pos + 42)].includes(0xffffffff)) return stop('ZIP64 entry.');
    const local = dword(pos + 42);
    if (local + 30 > start || dword(local) !== 0x04034b50 ||
        local + 30 + word(local + 26) + word(local + 28) + packed > start) {
      return stop('Invalid local record bounds.');
    }
    const raw = bytes.subarray(pos + 46, pos + 46 + nameSize);
    const legacy = !(flags & 0x800) && raw.some(b => b > 127);
    if (legacy) legacyNames++;
    const name = legacy ? '[legacy name]' : decoder.decode(raw);
    names.add(name);
    if (i < 32) entries.push({
      name: safeDisplay(name.slice(0, 160)) + (name.length > 160 ? '…' : ''),
      size, packed, encrypted: Boolean(flags & 1)
    });
    expanded += size;
    if (flags & 1) encrypted++;
    pos = next;
  }
  if (pos !== end) return stop('Entry count and directory length disagree.');
  profile.archive = {count, expanded, encrypted, entries};
  profile.fields.push(['Directory entries', String(count)], ['Declared total', expanded.toLocaleString('en-US') + ' bytes']);
  if (encrypted) profile.notes.push(encrypted + ' entries marked encrypted.');
  if (legacyNames) profile.notes.push('Non-UTF-8 filenames omitted.');
  if (names.has('[Content_Types].xml')) {
    for (const [path, label, extensions] of [
      ['word/document.xml', 'Word', 'docx docm dotx dotm'],
      ['xl/workbook.xml', 'Excel', 'xlsx xlsm xltx xltm'],
      ['ppt/presentation.xml', 'PowerPoint', 'pptx pptm ppsx ppsm potx potm']
    ]) {
      if (!names.has(path)) continue;
      profile.format = label + ' package · ZIP';
      profile.extensions = extensions.split(' ').concat('zip');
      if (names.has(path.split('/')[0] + '/vbaProject.bin')) {
        profile.notes.push('VBA project listed in the package. Its contents were not inspected.');
      }
      break;
    }
  }
}
