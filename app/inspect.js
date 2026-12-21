// Format-specific observations are separate from signature matches.
function safeDisplay(text) {
  return text.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '�');
}
function inspectFile(bytes, filename) {
  const n = bytes.length;
  const view = new DataView(bytes.buffer, bytes.byteOffset, n);
  const u16 = p => view.getUint16(p, true), u32 = p => view.getUint32(p, true);
  const be32 = p => view.getUint32(p, false);
  const ascii = (p, length) => String.fromCharCode(...bytes.subarray(p, p + length));
  const starts = (...seq) => seq.every((v, i) => bytes[i] === v);
  const info = {format: n ? 'Other data' : 'Empty file', fields: [], notes: [], extensions: []};
  function mark(format, extensions = '') {
    info.format = format;
    info.extensions = extensions ? extensions.split(' ') : [];
  }
  function windows() {
    mark('MZ header · PE unverified');
    if (n < 64) return;
    const pe = u32(60);
    if (pe < 64 || pe + 24 > n || u32(pe) !== 0x4550) return;
    const machine = u16(pe+4), count = u16(pe+6), opt = u16(pe+20), flags = u16(pe+22);
    const table = pe + 24 + opt;
    if (!count || count > 96 || table + 40*count > n || opt < 2) return;
    const magic = u16(pe+24);
    if (magic === 0x10b ? opt < 96 : magic !== 0x20b || opt < 112) return;
    const sections = [];
    for (let i=0; i<count; i++) {
      const p = table + i*40, size = u32(p+16), offset = u32(p+20);
      if (size && offset+size > n) return;
      sections.push({name: safeDisplay(ascii(p,8).split('\0')[0]), offset, size});
    }
    const arch = ({332:'x86',34404:'x64',43620:'ARM64'})[machine] || 'other CPU';
    const kind = flags & 0x2000 ? 'DLL' : flags & 2 ? 'executable' : 'image';
    mark('Windows ' + kind + ' · ' + arch + ' · ' + count + ' sections', 'exe dll sys scr ocx cpl efi pyd mui');
    info.fields.push(['Layout', magic === 0x10b ? 'PE32' : 'PE32+'], ['Architecture', arch]);
    info.sections = sections;
  }
  function textSample() {
    const prefix = bytes.subarray(0, 8192);
    if (starts(255,254) || starts(254,255)) {
      mark('Text-like data');
      info.fields.push(['Byte order mark', bytes[0] === 255 ? 'UTF-16 LE' : 'UTF-16 BE']);
      return;
    }
    let text;
    try { text = new TextDecoder('utf-8',{fatal:true}).decode(prefix,{stream:n>prefix.length}); }
    catch { return; }
    if (/[\x00-\x08\x0b\x0e-\x1f\x7f]/.test(text)) return;
    mark('Text-like data');
    info.fields.push(['Encoding sample', 'UTF-8 compatible']);
    if (n > prefix.length) info.fields.push(['Text sample', 'First 8 KiB']);
    else {
      info.fields.push(['Lines', String(text.split(/\r\n?|\n/).length - Number(/[\r\n]$/.test(text)))]);
      if (/^\s*[\[{]/.test(text)) {
        try {
          const parsed = JSON.parse(text);
          mark('JSON document');
          info.fields.push([Array.isArray(parsed) ? 'Array items' : 'Top-level keys', String(Object.keys(parsed).length)]);
        } catch { /* Plain text may start with a bracket. */ }
      }
    }
  }
  if (n === 0) return info;
  if (starts(0x4d,0x5a)) {
    windows();
    if (!info.sections) info.notes.push('Incomplete or unsupported Windows image layout.');
  } else if (starts(0x50,0x4b,3,4) || starts(0x50,0x4b,5,6)) {
    mark('ZIP container', 'zip jar war apk epub odt ods odp docx docm xlsx xlsm pptx pptm vsix whl');
    inspectZip(bytes,info);
  } else if (starts(137,80,78,71,13,10,26,10)) {
    mark('PNG image','png apng');
    if (n >= 33 && be32(8) === 13 && ascii(12,4) === 'IHDR' && be32(16) && be32(20)) {
      info.fields.push(['Dimensions', be32(16)+' × '+be32(20)+' px'], ['Bit depth',String(bytes[24])]);
    } else info.notes.push('Missing or incomplete PNG image header.');
  } else if (/^GIF(87|89)a$/.test(ascii(0,6))) {
    mark('GIF image','gif');
    if (n>=13) info.fields.push(['Dimensions', u16(6)+' × '+u16(8)+' px']);
    else info.notes.push('Incomplete GIF header.');
  } else if (starts(255,216,255)) mark('JPEG image','jpg jpeg jpe jfif');
  else if (ascii(0,5)==='%PDF-') {
    mark('PDF header','pdf');
    const version = ascii(5,3);
    if (/^\d\.\d$/.test(version)) info.fields.push(['PDF version',version]);
    if (!ascii(Math.max(0,n-1024),1024).includes('%%EOF')) info.notes.push('No PDF end marker in the last 1,024 bytes.');
  } else if (starts(127,69,76,70)) {
    mark('ELF header');
    if (n>=20 && [1,2].includes(bytes[4]) && [1,2].includes(bytes[5])) {
      const little = bytes[5]===1, machine = view.getUint16(18,little);
      info.fields.push(['Class',bytes[4]===1?'32-bit':'64-bit'],['Byte order',little?'Little-endian':'Big-endian'],
        ['Architecture',({3:'x86',40:'ARM',62:'x86-64',183:'AArch64',243:'RISC-V'})[machine] || 'Machine '+machine]);
    } else info.notes.push('Incomplete or unsupported ELF header.');
  } else if (starts(31,139,8)) mark('Gzip stream','gz gzip tgz svgz');
  else if (starts(55,122,188,175,39,28)) mark('7-Zip archive','7z');
  else if (starts(82,97,114,33,26,7)) mark('RAR archive','rar');
  else if (starts(0,97,115,109)) mark('WebAssembly header','wasm');
  else if (ascii(0,16)==='SQLite format 3\0') {
    mark('SQLite database','db db3 sqlite sqlite3');
    if (n>=100) {
      const pageSize=view.getUint16(16);
      info.fields.push(['Page size',(pageSize===1?65536:pageSize)+' bytes']);
    }
  } else if (ascii(0,4)==='RIFF' && n>=12) {
    const kind=ascii(8,4);
    if (kind==='WEBP') mark('WebP image','webp');
    else if (kind==='WAVE') mark('WAVE audio','wav wave');
    else if (kind==='AVI ') mark('AVI video','avi');
    else mark('RIFF container');
  } else if (n>=12 && ascii(4,4)==='ftyp') {
    mark('ISO media container');
    info.fields.push(['Major brand', safeDisplay(ascii(8,4))]);
  } else textSample();

  const ext = filename.split(/[\\/]/).pop().match(/\.([a-z0-9]{1,12})$/i)?.[1].toLowerCase();
  if (ext && info.extensions.length && !info.extensions.includes(ext)) {
    info.mismatch = true;
    info.notes.push('Extension .'+ext+' is unusual for this header. Check the file origin.');
  }
  if (/[\u202a-\u202e\u2066-\u2069]/.test(filename)) info.notes.push('Name contains directional formatting characters.');
  return info;
}

function summarizeBytes(histogram, length) {
  const bands = Array(16).fill(0);
  let entropy = 0, distinct = 0;
  for (let i=0; i<256; i++) {
    const count = histogram[i];
    if (!count) continue;
    distinct++;
    const p = count/length;
    entropy -= p*Math.log2(p);
    bands[i>>4] += count;
  }
  return {entropy:length ? Number(entropy.toFixed(3)) : null, distinct, bands};
}
