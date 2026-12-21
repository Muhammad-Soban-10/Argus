#!/usr/bin/env node
// Node adapter for the same offline engine used by the dashboard.
// Only these fixed application scripts are compiled. Inputs are always byte arrays.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {webcrypto} = require('node:crypto');

function engine() {
  const context = vm.createContext({
    TextEncoder, TextDecoder, crypto:webcrypto, DOMException, performance,
    setTimeout, clearTimeout, console
  });
  for (const module of ['match-code','cpu','rules','archive','inspect','scan']) {
    const filename=path.join(__dirname,'app',module+'.js');
    vm.runInContext(fs.readFileSync(filename,'utf8'), context, {filename});
  }
  return vm.runInContext('({scanFile, rules, buildReport, inspectFile, maxSize})',context);
}

async function main(paths) {
  if (!paths.length || paths.includes('--help') || paths.length>300) {
    console.error('Usage: node argus.cjs FILE [FILE ...]  (1–300 individual files, JSON on stdout)');
    process.exitCode=paths.includes('--help') ? 0 : 2;
    return;
  }
  const api=engine(), rows=[], seen=new Map();
  for (const source of paths) {
    const name=path.basename(source);
    let row;
    try {
      const stat=await fs.promises.lstat(source);
      if (!stat.isFile()) throw Error('Expected a regular file');
      const file={name,size:stat.size,async arrayBuffer(){
        // Cap the read at the observed length even if the file grows.
        const handle=await fs.promises.open(source,'r');
        try {
          const data=new Uint8Array(stat.size);
          let pos=0;
          while(pos<data.length) {
            const {bytesRead}=await handle.read(data,pos,data.length-pos,pos);
            if (!bytesRead) throw Error('Short read');
            pos+=bytesRead;
          }
          const after=await handle.stat();
          if (after.size!==stat.size || after.mtimeMs!==stat.mtimeMs) throw Error('Changed during read');
          return data.buffer;
        } finally { await handle.close(); }
      }};
      row=await api.scanFile(file,api.rules,()=>{},new AbortController().signal);
    } catch {
      row={name,size:null,format:'',error:'Cannot read this regular file.',date:new Date().toISOString(),hits:[],stages:[]};
    }
    if (row.error) process.exitCode=1;
    else {
      const prior=seen.get(row.digest);
      if (prior) prior.duplicate=row.duplicate=true;
      else seen.set(row.digest,row);
    }
    rows.push(row);
  }
  console.log(JSON.stringify(api.buildReport(rows),null,2));
}
module.exports=engine;
if (require.main===module) main(process.argv.slice(2)).catch(error=>{
  console.error(error.message);
  process.exitCode=1;
});
