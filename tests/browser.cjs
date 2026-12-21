// Optional release checks. Node, Playwright and Chrome, offline.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {pathToFileURL}=require('node:url');
const root=path.resolve(__dirname,'..'), samples=path.join(root,'Samples');
const files=fs.readdirSync(samples).flatMap(dir=>fs.readdirSync(path.join(samples,dir)).map(n=>path.join(samples,dir,n)));
const db=JSON.parse(fs.readFileSync(path.join(root,'src/signatures.json')));
(async()=>{
 const browser=await chromium.launch({channel:process.env.ARGUS_BROWSER || 'chrome',headless:true});
 try {
 const p=await browser.newPage({viewport:{width:1366,height:885}});
 p.setDefaultTimeout(7500);
 const errors=[];
 p.on('pageerror',e=>errors.push(e.message));
 p.on('console',m=>{if(m.type()==='error')errors.push(m.text())});
 p.on('request',r=>{if(!r.url().startsWith('file:'))errors.push(r.url())});
 const shot=async name=>{if(process.env.SHOTS)await p.screenshot({path:path.join(process.env.SHOTS,'argus-'+name+'.png'),fullPage:true})};
 const click=s=>p.locator(s).first().click();
 const wait=async n=>p.waitForFunction(k=>document.querySelectorAll('article').length===k&&document.getElementById('live').hidden,n,{timeout:30000});
 const pick=async input=>{await p.setInputFiles('#picker',input);await wait(1)};
 const clear=()=>click('#clear');
 const fixture=(data,name='test.txt')=>({name,mimeType:'application/octet-stream',buffer:Buffer.from(data)});
 const result=()=>p.locator('article').first().textContent();
 await p.goto(pathToFileURL(process.env.SINGLE||path.join(root,'Argus.html')).href);
 await shot('home');
 await click('#rulesBtn');
 assert.equal(await p.locator('.reference').count(),5);
 await p.fill('.finder','WannaCry');
 assert.equal(await p.locator('.reference').count(),1);
 await click('.reference summary');
 await shot('catalog');
 await p.keyboard.press('Escape');
 await click('#hashBtn');
 await click('.lookup .outline');
 assert.match(await p.locator('.lookupResult').textContent(),/DarkSide/);
 await shot('lookup');
 await p.fill('#hashText','f'.repeat(64));await click('.lookup .primary');
 assert.match(await p.locator('.lookupResult').textContent(),/No catalog match/);
 await p.fill('#hashText','abc');await click('.lookup .primary');
 assert.match(await p.locator('.lookupResult').textContent(),/64-character/);
 await p.keyboard.press('Escape');
 // No malware is opened. Exercise catalog lookup with the published digest bytes.
 const results=await p.evaluate(()=>hashes.map(h=>identify(asDigest(h.hash))));
 assert.deepEqual(results,db.hashes);
 console.log('PASS -',results.length,'catalog entries resolved correctly');
 assert.equal(await p.evaluate(()=>identify(new Uint8Array(32))),null);
 await p.check('#steps');await click('#tryBtn');await p.locator('#content .entry').nth(3).click();
 for(const stage of ['File in memory','Header checked','Fingerprint checked','MASM search']){
  await p.waitForFunction(s=>document.getElementById('phase').textContent.startsWith(s),stage);
  if(stage==='MASM search')await shot('progress');
  await click('#next');
 }
 await wait(1);
 assert.match(await result(),/Demo only.*Ransomware/);await click('.panel > .trace summary');await shot('card');
 await clear();
 await p.setInputFiles('#picker',files[0]);await p.waitForSelector('#next');await click('#stop');await wait(1);
 assert.match(await result(),/Cancelled/);await clear();
 await p.setInputFiles('#picker',files[1]);await p.waitForSelector('#next');
 await click('#auto');await wait(1);assert(!await p.isChecked('#steps'));await clear();
 await p.check('#steps');
 await p.setInputFiles('#picker',files.slice(0,2));await wait(2);await clear();
 assert.equal(await p.locator('#ruleCount').textContent(),'3,106');
 assert(await p.isChecked('#steps'));
 const picker=p.waitForEvent('filechooser');
 await click('#folderBtn');await (await picker).setFiles(samples);
 await wait(files.length);await p.uncheck('#steps');
 for(const f of files) {
  const file=fs.readFileSync(f), digest=crypto.createHash('sha256').update(file).digest('hex');
  const wanted=db.hashes.find(r=>r.hash===digest);
  const hits=db.rules.map(r=>file.indexOf(r.text)).filter(i=>i>=0);
  const row=p.locator('article').filter({hasText:path.basename(f)});
  assert.equal(await row.count(),1);
  assert.equal(await row.locator('.details').count(),hits.length);
  assert.equal(await row.locator('.resultHead .badge').textContent(),wanted?'Type demo':hits.length?'Marker found':'No matches');
  assert.equal(await row.locator('.digest').textContent(),digest);
  const info=await row.textContent();
  for(const offset of hits)assert(info.includes('byte '+offset));
  if(wanted)assert(info.includes(wanted.type));
  if(f.endsWith('Archive.zip'))assert.match(info,/Archive inventory/);
  if(f.endsWith('Truncated header.dat'))assert.match(info,/PE unverified/);
 }
 for(const type of ['Text report','CSV table']){
  await click('#exportBtn');
  const done=p.waitForEvent('download');
  await p.getByText(type,{exact:true}).click();
  const report=await done;
  assert.match(report.suggestedFilename(),/^Argus-report\.(txt|csv)$/);
  const content=fs.readFileSync(await report.path(),'utf8');
  assert(content.includes('Ransomware')&&content.includes('Archive.zip')&&content.includes('Inventory.csv'));
 }
 console.log('PASS - catalog, folder ('+files.length+' files), file hashes, PE detection, steps, cancellation, report exports');
 await clear();
 await click('#tryBtn');await p.getByText('Archive.zip',{exact:false}).first().click();await wait(1);
 await p.getByText(/Archive inventory/).click();
 assert.equal(await p.locator('.inventory tr').count(),4);
 assert.match(await result(),/media\/peach.png/);
 if(process.env.SHOTS) {
   await p.locator('article').first().screenshot({path:path.join(process.env.SHOTS,'argus-archive.png')});
 }
 const sha=await p.locator('article .digest').innerText();
 await click('.fingerprint button');
 for(const [value,expected] of [['abc','64 hexadecimal'],['0'.repeat(64),'Different checksums'],[sha.toUpperCase(),'Checksums match']]){
   await p.fill('#expected',value);
   assert((await p.locator('#content [role=status]').innerText()).includes(expected));
 }
 await click('#dismiss');
 await click('#tryBtn');await p.getByText(/Postcard.txt/).first().click();await wait(2);
 assert.match(await result(),/32 × 16 px/);
 await p.getByText('Byte distribution & hex preview').first().click();
 assert.equal(await p.locator('article:first-child .bands meter').count(),16);
 if(process.env.SHOTS) {
   await p.locator('article').first().screenshot({path:path.join(process.env.SHOTS,'argus-review.png')});
 }
 await p.setInputFiles('#picker',path.join(samples,'05 - File formats/Archive.zip'));await wait(3);
 await p.selectOption('#filter','copies');
 assert.equal(await p.locator('article:visible').count(),2);
 await p.fill('#search','no-such-item');
 assert(await p.locator('#noResults').isVisible());
 await click('#exportBtn');await p.getByText('Reset filters').click();
 await p.selectOption('#filter','notes');
 assert.equal(await p.locator('article:visible').count(),1);
 await click('#exportBtn');
 const jsonReady=p.waitForEvent('download');
 await p.getByText('JSON report',{exact:true}).click();
 const report=JSON.parse(fs.readFileSync(await (await jsonReady).path(),'utf8'));
 assert.equal(report.results.length,1);
 assert.equal(report.results[0].profile.mismatch,true);
 assert(!('preview' in report.results[0]));
 for(const width of [390,320]) {
   await p.setViewportSize({width,height:820});
   assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 }
 await p.setViewportSize({width:1366,height:885});
 await clear();
 await pick(fixture('demo','=sum(1).txt'));
 await click('#exportBtn');
 const csvReady=p.waitForEvent('download');
 await p.getByText('CSV table').click();
 const csv=fs.readFileSync(await (await csvReady).path(),'utf8');
 assert(csv.includes("\"'=sum(1).txt\""));
 await clear();
 await p.setInputFiles('#picker',Array.from({length:301},(_,i)=>fixture('abc',i+'.txt')));
 await p.waitForFunction(()=>document.querySelector('#message').textContent.includes('300 files or fewer'));
 assert.equal(await p.locator('article').count(),0);
 console.log('PASS - archive viewer, checksum, byte preview, duplicates, filters, JSON privacy, CSV quoting and batch limit');
 await pick(fixture('LAB-REMOTE-ACCESS', 'rename.exe'));
 assert.match(await result(),/Text-like data|Marker found/);
 assert.match(await result(),/type unknown/);
 await clear();
 await pick(fixture(''));assert.match(await result(),/Empty file/);await clear();
 const oversize=await p.evaluate(async()=>verdict(await scanFile({name:'limit',size:192*1024*1024+1},[],()=>{},new AbortController().signal)));
 assert.equal(oversize,'Not scanned');
 const boundary=Buffer.alloc(9437184);
 boundary.write(db.rules[0].text,65530);
 boundary.write(db.rules[1].text,boundary.length-db.rules[1].text.length);
 await pick(fixture(boundary));
 assert((await result()).includes('byte 65530'));
 assert((await result()).includes('byte '+(9437184-db.rules[1].text.length)));
 await clear();
 await click('#rulesBtn');await p.getByText('Add text signature').click();
 const fields=p.locator('.editor input');
 await fields.nth(0).fill('Demo code');await fields.nth(1).fill('HI');
 await click('.editor .primary');assert(await p.locator('.editor p').textContent());
 await fields.nth(1).fill('VIVA-DEMO');await click('.editor .primary');await click('#dismiss');
 await p.reload();
 await pick(fixture('prefix VIVA-DEMO'));
 assert.match(await result(),/Demo code/);await clear();
 await click('#rulesBtn');await click('.entry .link');await fields.nth(1).fill('CHANGED');
 await click('.editor .primary');await click('.entry .link');await click('.editor button.warning');await click('#dismiss');
 await pick(fixture('CHANGED VIVA-DEMO'));assert.match(await result(),/No matches/);await clear();
 await p.evaluate(()=>{
  const dt=new DataTransfer();
  dt.items.add(new File(['LAB-REMOTE-ACCESS'],'drop.txt'));
  document.getElementById('drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));
 });
 await wait(1);assert.match(await result(),/Remote access/);await clear();
 await click('#tryBtn');await p.locator('#content .entry').nth(2).click();await wait(1);
 for(const width of [1024,768,680,390,320]){
  await p.setViewportSize({width,height:850});
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'width '+width);
  if(width===390)await shot('phone');
 }
 assert.deepEqual(errors,[]);
 console.log('PASS - custom rules, boundaries, file selection, drag & drop, sample picker, mobile, no external requests');
 } finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
