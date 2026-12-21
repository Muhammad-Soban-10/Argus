// UI helpers. Use textContent for all file names and user-entered text.
const $ = id => document.getElementById(id);
function node(tag,css='',text) {
  const el=document.createElement(tag);
  el.className=css;
  if(text!==undefined) el.textContent=text;
  return el;
}
function button(text,css,fn) {
  const b=node('button',css,text);
  b.type='button';
  b.onclick=fn;
  return b;
}
function icon(id,css='') {
  const ns='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(ns,'svg');
  const use=document.createElementNS(ns,'use');
  use.setAttribute('href','#'+id);
  svg.setAttribute('class',css);
  svg.setAttribute('aria-hidden','true');
  svg.append(use);
  return svg;
}
function label(name,subtitle) {
  const text=node('span','filename',name);
  text.append(node('span','meta',subtitle));
  return text;
}
function dialog(title,description) {
  $('modalTitle').textContent=title;
  $('modal').setAttribute('aria-labelledby','modalTitle');
  $('content').replaceChildren(node('p','',description));
  if (!$('modal').open) $('modal').showModal();
  $('modal').scrollTop=0;
}
function sizeLabel(n) {
  if(n<1024) return n+(n===1?' byte':' bytes');
  if(n<1048576) return (n/1024).toFixed(1)+' KiB';
  return (n/1048576).toFixed(1)+' MiB';
}
$('dismiss').onclick=()=>$('modal').close();
$('modal').onclick=e=>{
  if(e.target!==$('modal'))return;
  const b=$('modal').getBoundingClientRect();
  if(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom) $('modal').close();
};

// Only user text markers are editable. They cannot assign a malware family.
let personal=[];
const storageKey='argus.class.markers.v1';
function validMarker(r) {
  return r && typeof r.text==='string' && typeof r.name==='string' &&
    /^[ -~]{2,40}$/.test(r.name) && /^[ -~]{3,48}$/.test(r.text) &&
    ['High','Medium','Low'].includes(r.level);
}
try {
  const rows=JSON.parse(localStorage.getItem(storageKey)||'[]');
  if (Array.isArray(rows) && rows.length<=6 && rows.every(validMarker))
    personal=rows.map(r=>({name:r.name,text:r.text,level:r.level,custom:true}));
} catch { /* local file storage can be disabled */ }
function getRules(){return [...rules,...personal]}
function ruleSummary() {
  const demos=hashes.filter(h=>h.demo).length;
  return (hashes.length-demos)+' published hashes · '+demos+' demo hashes · '+getRules().length+' text markers';
}
function countRules(){
  $('ruleCount').textContent=(getRules().length+hashes.length).toLocaleString('en-US');
  $('rulesBtn').title=ruleSummary();
}
function saveRules(){
  countRules();
  showLibrary();
  try {localStorage.setItem(storageKey,JSON.stringify(personal))}
  catch { $('content').prepend(node('p','warning','Storage unavailable. Changes last until reload.')) }
}
function editRule(index) {
  const old=personal[index]||{name:'',text:'',level:'Low'};
  dialog(index<0?'New text signature':'Edit text signature','Enter a phrase that appears in your sample. Matching is case-sensitive.');
  const form=node('form','editor');
  const name=node('input'), text=node('input'), level=node('select');
  name.value=old.name; text.value=old.text; name.maxLength=40;text.maxLength=48;
  for(const v of ['Low','Medium','High']) level.append(node('option','',v));
  level.value=old.level;
  for(const [title,field] of [['Rule name',name],['Exact text to find',text],['Severity',level]]) {
    const l=node('label','',title);
    l.append(field);form.append(l);
  }
  const err=node('p','warning');
  const submit=node('button','primary','Save signature');
  submit.type='submit';
  form.append(err,submit,button('Back','outline',showLibrary));
  if(index>=0)form.append(button('Remove','warning',()=>{personal.splice(index,1);saveRules()}));
  form.onsubmit=e=>{
    e.preventDefault();
    const r={name:name.value.trim(),text:text.value.trim(),level:level.value,custom:true};
    if(!validMarker(r))return err.textContent='Use printable ASCII. Name 2–40 characters, text 3–48.';
    const others=rules.concat(personal.filter((_,i)=>i!==index));
    if(others.some(s=>s.name.toLowerCase()===r.name.toLowerCase()||s.text===r.text))
      return err.textContent='Choose a unique name and text.';
    if(index<0)personal.push(r);else personal[index]=r;
    saveRules();
  };
  $('content').append(form);name.focus();
}
// A reference lookup never opens the file represented by a digest.
const published=hashes.filter(h=>!h.demo);
const families=new Map();
for(const row of published) {
  if(!families.has(row.family)) families.set(row.family,[]);
  families.get(row.family).push(row);
}
function citation(r) {
  const a=node('a','sourceLink',r.source);
  a.href=r.url;
  a.target='_blank';
  a.rel='noopener noreferrer';
  return a;
}
function lookup(initial=''){
  dialog('Check a hash','Look up a SHA-256 from a report. The lookup stays on this device and does not require a file.');
  const box=$('content');
  const form=node('form','editor lookup');
  const label=node('label','','SHA-256 fingerprint');
  const input=node('textarea');
  input.id='hashText';input.rows=3;input.spellcheck=false;
  input.placeholder='Paste 64 hexadecimal characters';
  input.value=initial;label.append(input);
  const go=node('button','primary','Check hash');
  go.type='submit';
  const output=node('div','lookupResult');
  output.setAttribute('aria-live','polite');
  const example=button('Use example','outline',()=>{
    input.value=published.find(x=>x.family==='DarkSide').hash;
    form.requestSubmit();
  });
  form.append(label,go,example);
  box.append(form,output);
  form.onsubmit=e=>{
    e.preventDefault();
    const text=input.value.trim();
    if(!/^[a-f0-9]{64}$/i.test(text)){
      output.replaceChildren(node('p','warning','Use a 64-character SHA-256 value with only 0–9 and A–F.'));
      return;
    }
    const row=identify(asDigest(text));
    output.replaceChildren();
    if(!row){
      output.append(node('strong','','No catalog match'),node('p','','An unknown fingerprint does not establish safety.'));
      return;
    }
    output.append(node('small','',row.demo?'Harmless demo fingerprint':'Exact catalog match'),
      node('h3','',row.demo?'Classroom example':row.family),node('div','',row.type),
      row.demo?node('p','',row.file):citation(row));
    output.append(node('p','','Reference lookup only. No local file was scanned.'));
  };
  input.oninput=()=>output.replaceChildren();
  input.focus();
  if(initial)form.requestSubmit();
}
$('hashBtn').onclick=()=>lookup();

function showLibrary(){
  dialog('Signature library','Exact SHA-256 matches identify catalog entries. Text markers never assign a malware family.');
  const box=$('content');
  const grid=node('div','numbers');
  for(const [n,title] of [[published.length,'Published hashes'],[families.size,'Family labels'],[getRules().length,'Text markers']]){
    const cell=node('div');
    cell.append(node('strong','',n.toLocaleString('en-US')),node('span','',title));grid.append(cell);
  }
  const search=node('input','finder');
  search.type='search';search.placeholder='Find a family or hash';
  search.setAttribute('aria-label',search.placeholder);
  const list=node('div','referenceList');
  const nav=node('div','paging');
  const sorted=[...families.keys()].sort((a,b)=>a.localeCompare(b));
  const pageSize=5;
  function render(page=0){
    const needle=search.value.trim().toLowerCase();
    const named=family=>family.toLowerCase().includes(needle);
    const matches=sorted.filter(f=>named(f)||families.get(f).some(x=>x.hash.startsWith(needle)));
    list.replaceChildren();nav.replaceChildren();
    if(!matches.length){
      list.append(node('p','','No matching family or fingerprint.'));
      return;
    }
    const start=page*pageSize;
    for(const family of matches.slice(start,start+pageSize)){
      const rows=families.get(family).filter(x=>named(family)||x.hash.startsWith(needle));
      const fold=node('details','reference');
      fold.append(node('summary','',family+' · '+rows.length+' '+(rows.length===1?'hash':'hashes')));
      for(const row of rows){
        fold.append(node('code','digest',row.hash),node('p','',row.type),citation(row));
      }
      list.append(fold);
    }
    if(matches.length>pageSize){
      const prev=button('Previous','link',()=>render(page-1));
      const next=button('Next','link',()=>render(page+1));
      prev.disabled=page===0;next.disabled=start+pageSize>=matches.length;
      nav.append(prev,node('span','',(start+1)+'–'+Math.min(start+pageSize,matches.length)+' of '+matches.length),next);
    }
  }
  search.oninput=()=>render();render();
  box.append(grid,search,list,nav);
  box.append(node('p','','Historical reference catalog. MOTIF research data (Joyce et al., 2022) plus CISA and Microsoft reports. Three additional demo hashes label harmless classroom cards.'));

  const notice=node('details','');
  notice.append(node('summary','','MOTIF catalog license and attribution'),
    node('p','','MOTIF data portions copyright \u00a9 Booz Allen Hamilton. All Rights Reserved. The adapted catalog is licensed under the Booz Allen Public License v1.0. The full source data table and importer are included at no charge in the project repository under src.'),
    document.getElementById('motifLicense').content.cloneNode(true));
  box.append(notice);
  box.append(node('h3','','Text markers'));
  for(const r of getRules()){
    const row=node('div','entry');
    const text=node('div','filename',r.name);
    text.append(document.createElement('br'),node('code','',r.text));
    row.append(text,node('span','badge '+r.level.toLowerCase(),r.level));
    if(r.custom)row.append(button('Edit','link',()=>editRule(personal.indexOf(r))));
    box.append(row);
  }
  if(personal.length<6)box.append(button('Add text signature','outline',()=>editRule(-1)));
  else box.append(node('p','','Six custom markers saved. Edit or remove one to add another.'));
}
$('rulesBtn').onclick=showLibrary;
countRules();

function download(name,mime,content) {
  const a=node('a');
  a.href=URL.createObjectURL(new Blob([content],{type:mime}));
  a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}
function exportReport(records){
  dialog('Export history',records.length+' selected by the current filters. Reports include filenames and hashes. JSON also includes archive names and section metadata. Hex previews are excluded.');
  if (!records.length) {
    $('content').append(button('Reset filters','outline',()=>{
      $('search').value=''; $('filter').value='all'; applyFilters(); $('modal').close();
    }));
    return;
  }
  const columns=['File','Bytes','Time UTC','Status','Format','Type','SHA-256','Source','Marker findings and offsets','Scan notes','Entropy (bits/byte)','Review notes','Duplicate','Metadata'];
  const rows=records.map(r=>[r.name,r.size,r.date,verdict(r),r.format,typeLabel(r),r.digest,
     r.identity?.url || r.identity?.source || '',
     r.hits.map(h=>h.rule.name+' ('+h.rule.level+') @ '+h.offset).join(' | '),
     r.stages.concat(r.error||[]).join(' | '), r.stats?.entropy ?? '',
     r.profile?.notes.join(' | ') || '',r.duplicate?'Yes':'',r.profile?.fields.map(([k,v])=>k+' = '+v).join(' | ') || '']);
  // Quote CSV fields and neutralize leading formula characters.
  const safe=x=>String(x).replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g,' ');
  const quote=x=>{
    let v=safe(x);
    if(/^\s*[=+@-]/.test(v))v="'"+v;
    return '"'+v.replace(/"/g,'""')+'"';
  };
  $('content').append(button('Text report','primary',()=>{
    const header='Argus | Static analysis only. No match cannot establish safety.\nByte offsets start at zero. Demo identities describe harmless fixtures.\n\n';
    download('Argus-report.txt','text/plain',header+rows.map(row=>row.map((x,i)=>columns[i]+': '+safe(x)).join('\n')).join('\n\n'));
    $('modal').close();
  }),button('CSV table','outline',()=>{
    download('Argus-report.csv','text/csv','\ufeff'+[columns,...rows].map(row=>row.map(quote).join(',')).join('\r\n'));
    $('modal').close();
  }));
  $('content').append(button('JSON report','outline',()=>{
    download('Argus-report.json','application/json',JSON.stringify(buildReport(records),null,2));
    $('modal').close();
  }));
}
