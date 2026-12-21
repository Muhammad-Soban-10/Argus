const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {createHash}=require('node:crypto');
const api=require('../argus.cjs')();
const root=path.resolve(__dirname,'..');
const sample=name=>fs.readFileSync(path.join(root,'Samples/05 - File formats',name));
const inspect=(buf,name='input')=>api.inspectFile(buf,name);
const scan=(bytes,rules=[])=>api.scanFile(new File([bytes],'test'),rules,()=>{},new AbortController().signal);
const zip=sample('Archive.zip'), png=sample('Postcard.txt');

test('UTF-8, empty input, binary text boundary, JSON and text sample limit',()=>{
  assert.equal(inspect(Buffer.alloc(0)).format,'Empty file');
  assert.equal(inspect(Buffer.from('سلام')).format,'Text-like data');
  assert.equal(inspect(Buffer.from([0x81])).format,'Other data');
  assert.equal(inspect(Buffer.from('{"demo":true}')).format,'JSON document');
  assert.equal(inspect(Buffer.from('a'.repeat(8191)+'é')).format,'Text-like data');
  assert.equal(inspect(Buffer.from('hello\0')).format,'Other data');
});
test('header notes, extensions and metadata',()=>{
  assert(inspect(png,'Postcard.txt').mismatch);
  assert(!inspect(png,'folder/Photo.PNG').mismatch);
  assert.equal(inspect(png).fields[0][1],'32 × 16 px');
  assert(inspect(Buffer.from('%PDF-1.7')).notes.length);
  assert.equal(inspect(Buffer.from('%PDF-1.7\n%%EOF')).notes.length,0);
  assert(inspect(png,'name\u202e.png').notes.length);
  assert.equal(inspect(Buffer.from('GIF89a')).notes.length,1);
  assert.equal(inspect(Buffer.from('RIFF....WEBP')).format,'WebP image');
  assert.equal(inspect(Buffer.from('SQLite format 3\0')).format,'SQLite database');
});
test('inert header fixtures for ELF and Windows section metadata',()=>{
  const elf=Buffer.alloc(64);
  elf.set([127,69,76,70,2,1]);elf.writeUInt16LE(62,18);
  assert.equal(inspect(elf).fields[2][1],'x86-64');
  const header=Buffer.alloc(256);
  header.write('MZ');header.writeUInt32LE(64,60);header.write('PE',64);
  header.writeUInt16LE(332,68);header.writeUInt16LE(1,70);
  header.writeUInt16LE(96,84);header.writeUInt16LE(2,86);header.writeUInt16LE(0x10b,88);
  header.write('.demo',184);
  assert.equal(inspect(header).sections[0].name,'.demo');
  header.writeUInt32LE(512,200);
  assert.match(inspect(header).format,/unverified/);
});
test('ZIP inventory, empty ZIP, directory bounds and unsupported layout',()=>{
  const profile=inspect(zip,'a.zip');
  assert.equal(profile.archive.count,3);
  assert.equal(profile.archive.entries[1].size,png.length);
  const empty=Buffer.alloc(22);
  empty.writeUInt32LE(0x06054b50);
  assert.equal(inspect(empty).archive.count,0);
  const invalid=Buffer.from(zip);
  invalid.writeUInt32LE(0xffffffff,zip.length-6);
  assert.match(inspect(invalid).notes[0],/ZIP64/);
  invalid.writeUInt32LE(1,zip.length-6);
  assert.equal(inspect(invalid).archive,undefined);
});
test('truncated PNG and archive inputs always return a bounded observation',()=>{
  for (const data of [zip,png]) {
    for (let n=0;n<data.length;n++) {
      const profile=inspect(data.subarray(0,n));
      assert(!profile.archive);
      assert(profile.format);
    }
  }
});
test('byte statistics cover the entire file after early marker hits',async()=>{
  const data=Buffer.alloc(256*800);
  for (let i=0;i<data.length;i++) data[i]=i%256;
  const r=await scan(data,[{name:'demo',level:'Low',text:'ABC'}]);
  assert.equal(r.stats.entropy,8);
  assert.equal(r.stats.distinct,256);
  assert(r.stats.bands.every(x=>x===12800));
  assert.equal(r.digest,createHash('sha256').update(data).digest('hex'));
  assert.equal(r.hits[0].offset,65);
  assert.equal(r.preview.length,64);
  assert.equal((await scan(Buffer.alloc(9))).stats.entropy,0);
  assert.equal((await scan(Buffer.alloc(0))).stats.entropy,null);
});
test('JSON omits byte preview and private marker values',async()=>{
  const r=await scan('TEST_MARKER',[{name:'Label',level:'Low',text:'TEST_MARKER'}]);
  const report=JSON.stringify(api.buildReport([r]));
  assert(!report.includes('TEST_MARKER') && !report.includes('preview'));
  assert.match(report,/Label/);
});
test('CLI handles spaces, duplicates, missing files and directories',()=>{
  const f=path.join(root,'Samples/05 - File formats/Archive.zip');
  const child=spawnSync(process.execPath,[path.join(root,'argus.cjs'),f,f,root,f+'.missing'],{encoding:'utf8'});
  assert.equal(child.status,1);
  const rows=JSON.parse(child.stdout).results;
  assert(rows[0].duplicate && rows[1].duplicate);
  assert.equal(rows[0].profile.archive.count,3);
  assert(rows[2].error && rows[3].error);
});
