// Static analysis only. Never execute, modify or upload the selected file.
const maxSize = 192 * 1024 * 1024;
const blockSize = 65536;
const encoder = new TextEncoder();
// Group by first byte. This is only a filter. The MASM code verifies all 32 bytes.
const fingerprints = Array.from({length:256},()=>[]);
function asDigest(text){
  if(!/^[0-9a-f]{64}$/i.test(text))throw Error('Expected a complete SHA-256');
  return Uint8Array.from(text.match(/../g), x => parseInt(x,16));
}
for(const row of hashes){
  const bytes=asDigest(row.hash);
  fingerprints[bytes[0]].push({bytes,row});
}

function identify(digest) {
  if (digest.length !== 32) throw Error('Invalid SHA-256 length');
  // Equal lengths mean the only possible match is the entire digest at index 0.
  for(const ref of fingerprints[digest[0]]){
    if(findPattern(digest,ref.bytes)===0)return ref.row;
  }
  return null;
}

function verdict(r) {
  if (r.error) return r.stopped ? 'Cancelled' : 'Not scanned';
  if (r.identity) return r.identity.demo ? 'Type demo' : 'Known hash';
  return r.hits.length ? 'Marker found' : 'No matches';
}
function typeLabel(r) {
  if (r.error) return 'Incomplete';
  if (!r.identity) return 'Unknown';
  return r.identity.demo ? 'Demo only · '+r.identity.type : r.identity.family+' · '+r.identity.type;
}

// A valid match must contain every byte of its marker at the right offset.
// Use the least common marker byte to skip impossible starts. MASM makes
// the final decision on each surviving candidate, in ascending file order.
function findCandidate(block, marker, counts) {
  if (block.length < marker.length) return -1;
  let probe = 0;
  for (let i=1; i<marker.length; i++) {
    if (counts[marker[i]] < counts[marker[probe]]) probe = i;
  }
  if (!counts[marker[probe]]) return -1;
  let pos = block.indexOf(marker[probe],probe);
  while (pos !== -1) {
    const start = pos-probe, end = start+marker.length;
    if (end>block.length) break;
    if (block[start]===marker[0] && block[end-1]===marker[marker.length-1]
        && findPattern(block.subarray(start,end),marker)===0) return start;
    pos=block.indexOf(marker[probe],pos+1);
  }
  return -1;
}

// Limit a stalled disk read or digest and let Cancel interrupt the wait.
function bounded(task,signal,milliseconds=15000) {
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>finish(reject,new DOMException('Operation took too long','TimeoutError')),milliseconds);
    const cancel=()=>finish(reject,signal.reason);
    function finish(callback,value) {
      clearTimeout(timer);
      signal.removeEventListener('abort',cancel);
      callback(value);
    }
    signal.addEventListener('abort',cancel,{once:true});
    task.then(value=>finish(resolve,value),error=>finish(reject,error));
    if (signal.aborted) cancel();
  });
}

async function scanFile(file, activeRules, progress, signal) {
  const started = performance.now();
  const result = {name:file.webkitRelativePath || file.name, size:file.size,
    date:new Date().toISOString(), hits:[], stages:[], blocks:0, checks:0,
    markers:activeRules.length, format:'', digest:'', identity:null};
  function stage(text) { result.stages.push(text); }
  async function update(label,detail,done,total,pause=true) {
    signal.throwIfAborted();
    await progress({label,detail,done,total,pause});
    signal.throwIfAborted();
  }
  const blocks = Math.ceil(file.size/blockSize);
  const total = 3 + blocks;
  try {
    if (file.size > maxSize) {
      result.error = 'Over the 192 MiB limit. No checks performed.';
      return result;
    }
    await update('Reading file','Local read only',0,total,false);
    const bytes = new Uint8Array(await bounded(file.arrayBuffer(),signal));
    if (bytes.length !== file.size) throw Error('Short read');
    stage('Read '+bytes.length.toLocaleString('en-US')+' bytes into memory.');
    await update('File in memory',result.stages[0],1,total);
    result.profile = inspectFile(bytes,result.name);
    result.format = result.profile.format;
    result.preview = Array.from(bytes.subarray(0,64));
    stage('Header check · '+result.format);
    await update('Header checked',result.format,2,total);
    const digest = new Uint8Array(await bounded(crypto.subtle.digest('SHA-256',bytes),signal));
    result.digest = Array.from(digest,x=>x.toString(16).padStart(2,'0')).join('');
    result.identity = identify(digest);
    stage('SHA-256 · '+fingerprints[digest[0]].length+' candidates out of '+hashes.length+' hashes · '+(result.identity ? typeLabel(result) : 'no catalog match'));
    await update('Fingerprint checked',result.stages[2],3,total);
    const patterns = activeRules.map(rule=>encoder.encode(rule.text));
    const seen = new Set();
    const counts = new Uint32Array(256);
    const histogram = new Uint32Array(256);
    const overlap = Math.max(1,...patterns.map(p=>p.length))-1;
    let lastPaint = performance.now();
    for (let start=0; start<bytes.length; start+=blockSize) {
      const end = Math.min(start+blockSize,bytes.length);
      // Count once per shared block, including every rule's overlap.
      counts.fill(0);
      const limit = Math.min(bytes.length,end+overlap);
      // Count the core block exactly once. Only marker matching needs overlap.
      for (let j=start; j<end; j++) counts[bytes[j]]++;
      for (let b=0; b<256; b++) histogram[b]+=counts[b];
      for (let j=end; j<limit; j++) counts[bytes[j]]++;
      for (let i=0; i<patterns.length; i++) {
        if (seen.has(i)) continue;
        const pattern = patterns[i];
        // Include the next M-1 bytes to catch a match split between blocks.
        const block = bytes.subarray(start,end+pattern.length-1);
        const offset = findCandidate(block,pattern,counts);
        result.checks++;
        if (offset >= 0) {
          seen.add(i);
          result.hits.push({rule:activeRules[i], offset:start+offset});
        }
      }
      result.blocks++;
      if (result.blocks === 1 || performance.now()-lastPaint >= 55 || end === bytes.length) {
        const detail = 'Offsets '+start.toLocaleString('en-US')+'–'+(end-1).toLocaleString('en-US')
            +' · '+seen.size+' of '+patterns.length+' markers found';
        await update('MASM search · block '+result.blocks+' of '+blocks,detail,3+result.blocks,total,result.blocks===1);
        if (end < bytes.length) await new Promise(resolve=>setTimeout(resolve,0));
        lastPaint = performance.now();
      }
    }
    result.stats = summarizeBytes(histogram, bytes.length);
    stage('MASM · '+result.blocks+' of '+blocks+' blocks visited, '+result.checks+' block/marker checks. '+
          (seen.size===patterns.length ? 'All markers found.' : 'End of file.'));
    signal.throwIfAborted();
  } catch (error) {
    result.stopped = signal.aborted;
    result.error = result.stopped ? 'Cancelled before completion.' :
      error.name==='TimeoutError' ? 'Read or digest timed out after 15 seconds. File not verified.' :
      'Incomplete scan. Check file access and open the app in a current Chrome or Edge browser.';
    delete result.preview;
    delete result.profile;
    result.hits = [];
    result.identity = null;
    if (!result.stopped && error.name!=='TimeoutError') console.error(error);
  } finally {
    result.elapsed = Math.round(performance.now()-started);
  }
  return result;
}

// Shared schema excludes raw bytes and the text of custom rules.
function buildReport(records) {
  const results=records.map(r=>({
      file:safeDisplay(r.name),bytes:r.size,time:r.date,status:verdict(r),sha256:r.digest || null,
      error:r.error || null,duplicate:Boolean(r.duplicate),profile:r.profile,stats:r.stats,
      identity:r.identity,markers:r.hits.map(h=>({name:h.rule.name,level:h.rule.level,offset:h.offset})),
      elapsedMs:r.elapsed,stages:r.stages
    }));
  return {schema:"argus/1",results};
}
