// Differential tests for the browser's byte filter, including overlaps.
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const assert=require('node:assert/strict');
const ctx=vm.createContext({TextDecoder,TextEncoder, setTimeout,clearTimeout,DOMException,performance,crypto:require('node:crypto').webcrypto});
for(const name of ['match-code','cpu','rules','archive','inspect','scan'])
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../app',name+'.js'),'utf8'),ctx);
let checked=0,seed=325;
function random(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed>>>24}
function compare(data,needle) {
  const counts=new Uint32Array(256);
  for(const b of data)counts[b]++;
  assert.equal(ctx.findCandidate(data,needle,counts),data.indexOf(needle));
  checked++;
}
for(let i=0;i<1500;i++){
 const data=Buffer.alloc(random()), key=Buffer.alloc(1+random()%48);
 const alphabet=i%2?256:3;
 for(let j=0;j<data.length;j++)data[j]=random()%alphabet;
 for(let j=0;j<key.length;j++)key[j]=random()%alphabet;
 if(i%3 && data.length>=key.length)key.copy(data,random()%(data.length-key.length+1));
 compare(data,key);
}
(async()=>{
 const c=new AbortController();
 const stalled=new Promise(()=>{});
 await assert.rejects(ctx.bounded(stalled,c.signal,10),{name:'TimeoutError'});
 const cancelled=ctx.bounded(stalled,c.signal);
 c.abort();
 await assert.rejects(cancelled,{name:'AbortError'});
 for(const offset of [0,1,65514,65515,65516,65530,65535,65536,131060,131072]){
   const bytes=Buffer.alloc(offset+32);
   bytes.write('LAB-CREDENTIAL-PROMPT',offset);
   const result=await ctx.scanFile(new File([bytes],'example'),[{text:'LAB-CREDENTIAL-PROMPT'}],()=>{},new AbortController().signal);
   assert.equal(result.hits[0].offset,offset);
 }
 console.log('PASS',checked,'byte-filter comparisons, 9 cross-block/edge cases, timeout and cancellation');
})().catch(err=>{console.error(err);process.exitCode=1});
