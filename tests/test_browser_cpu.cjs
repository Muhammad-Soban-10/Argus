// Exercise the browser teaching simulator against a reference byte search.
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const assert=require('node:assert/strict');
const ctx=vm.createContext({});
for(const name of ['match-code','cpu','examples']) {
 vm.runInContext(fs.readFileSync(path.join(__dirname,'../app',name+'.js'),'utf8'),ctx);
}
for(const ex of vm.runInContext('examples',ctx)){
 const dir=path.join(__dirname,'../Samples');
 const sub=fs.readdirSync(dir).find(s=>fs.existsSync(path.join(dir,s,ex.name)));
 assert.equal(fs.readFileSync(path.join(dir,sub,ex.name),'utf8'),ex.body);
}
function check(data,key){
 const got=ctx.findPattern(data,key);
 assert.equal(got,key.length?data.indexOf(key):-1);
}
for(let i=0;i<512;i++){
 const data=Buffer.alloc(i,65);
 if(i)data[i-1]=66;
 check(data,Buffer.from('AB'));
 check(data,Buffer.from('AAA'));
 check(data,Buffer.from('C'));
}
check(Buffer.from([0,1,255,0]),Buffer.from([255,0]));
check(Buffer.from([0,1,255,0]),Buffer.alloc(0));
console.log('PASS - 1538 browser CPU checks and sample consistency');
