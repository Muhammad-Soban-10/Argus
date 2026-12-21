// The same flow handles files, folders and built-in classroom examples.
const historyRows=[];
let controller=null;
let stepMode=false;
const duration=ms=>ms<1000?Math.round(ms)+' ms':(ms/1000).toFixed(1)+' s';
function showResult(r,autoExpand){
  const item=node('article');
  const head=node('button','resultHead');
  const picture=node('span','fileicon');picture.append(icon('doc'));
  const color=r.error?'unknown':r.identity?.demo?'low':r.identity?'flagged':r.hits.length?'medium':'neutral';
  const badge=node('span','badge '+color,verdict(r));
  const summary=r.error?'Incomplete':r.identity?typeLabel(r):r.hits.length?
    r.hits.length+' of '+r.markers+' markers found':r.format;
  const title=label(safeDisplay(r.name),sizeLabel(r.size)+' · '+summary);
  const meta=title.querySelector('.meta');
  if(r.profile?.notes.length)meta.append(node('span','reviewTag',' · Review'));
  meta.append(node('span','copyBadge'));
  head.append(picture,title,badge,icon('back','chev'));
  const panel=node('div','panel');
  panel.id='file-'+historyRows.length;
  head.setAttribute('aria-controls',panel.id);
  function expand(open){
    panel.hidden=!open;
    head.setAttribute('aria-expanded',String(open));
  }
  head.onclick=()=>expand(panel.hidden);
  expand(Boolean(r.error||r.identity||r.hits.length||r.profile?.notes.length||autoExpand));
  item.append(head,panel);
  if(r.error)panel.append(node('p','warning',r.error));
  else{
    if(r.identity){
      panel.append(node('strong','',typeLabel(r)));
      panel.append(node('p','',r.identity.demo?
        'Harmless training card. The example type comes from its exact demo fingerprint.':
        'Exact SHA-256 match · '+r.identity.source+'. See Signatures for the source.'));
    }else if(r.hits.length){
      panel.append(node('p','','Malware type unknown. No published fingerprint matched.'));
    }
    for(const {rule,offset} of r.hits){
      const line=node('div','details');
      line.append(node('span','badge '+rule.level.toLowerCase(),rule.level),
        node('strong','',rule.name),node('span','meta','First match at byte '+offset));
      panel.append(line);
    }
    if(r.hits.length)panel.append(node('p','','Text markers alone do not identify malware.'));
    if(!r.hits.length&&!r.identity)panel.append(node('p','','No catalog or marker match. This does not establish file safety.'));
    const trace=node('details','trace');
    trace.append(node('summary','','Scan details · '+r.elapsed+' ms elapsed'));
    for(const line of r.stages)trace.append(node('p','',line));
    panel.append(evidencePanel(r),trace);
  }
  $('results').prepend(item);
  registerResult(item,r);
  $('empty').hidden=true;
  $('historyActions').hidden=false;
}

function paintProgress({label,detail,done,total,pause},signal){
  $('phase').textContent=label;
  $('percentage').textContent=Math.floor(100*done/total)+'%';
  $('meter').max=total;
  $('meter').value=done;
  $('readout').textContent=detail;
  if(!pause || !stepMode)return;
  $('next').textContent=done===total?'Show result':'Next step';
  // In step mode the scan stops at a real checkpoint until the user continues.
  $('paused').hidden=false;
  return new Promise(resolve=>{
    function resume(){
      $('paused').hidden=true;
      $('auto').onclick=null;
      $('next').onclick=null;
      signal.removeEventListener('abort',resume);
      resolve();
    }
    $('next').onclick=resume;
    $('auto').onclick=()=>{
      stepMode=false;
      $('steps').checked=false;
      resume();
    };
    signal.addEventListener('abort',resume,{once:true});
  });
}
function toggleBusy(busy){
  $('drop').classList.toggle('busy',busy);
  $('live').hidden=!busy;
  $('hashBtn').disabled=busy;
  for(const id of ['choose','tryBtn','folderBtn','clear','exportBtn','rulesBtn','steps'])$(id).disabled=busy;
}
async function scanBatch(files,folder=false){
  if(controller || !files.length)return;
  if(files.length>300){
    $('message').textContent='No scan started. Select 300 files or fewer at a time.';
    return;
  }
  controller=new AbortController();
  const signal=controller.signal;
  const activeRules=getRules();
  stepMode=$('steps').checked && files.length===1 && !folder && !files[0].webkitRelativePath;
  $('filter').value='all';
  $('search').value='';
  applyFilters();
  toggleBusy(true);
  $('message').textContent=ruleSummary();
  let checked=0,skipped=0;
  const started=performance.now();
  const clock=()=>{ $('timing').textContent=duration(performance.now()-started)+' elapsed · '+(stepMode?'Single-file demo':'Automatic scan') };
  clock();
  const timer=setInterval(clock,500);
  try {
    for(let i=0; i<files.length&&!signal.aborted; i++){
      const file=files[i];
      $('batchLabel').textContent='File '+(i+1)+' of '+files.length+(i?' · '+checked+' completed earlier':'');
      $('current').textContent=safeDisplay(file.webkitRelativePath||file.name);
      const result=await scanFile(file,activeRules,p=>paintProgress(p,signal),signal);
      historyRows.unshift(result);
      showResult(result,files.length===1);
      if(result.error)skipped++;else checked++;
    }
    const elapsed=duration(performance.now()-started);
    $('message').textContent=(signal.aborted?'Cancelled · ':'')+(files.length===1?(checked?'File checked':'Scan incomplete'):checked+' of '+files.length+' files checked')+
      (skipped && files.length>1?' · '+skipped+' incomplete':'')+(files.length-checked-skipped?' · '+(files.length-checked-skipped)+' not started':'')+
      ' · '+elapsed+' elapsed · '+(hashes.length+activeRules.length)+' signatures configured';
  }finally{
    clearInterval(timer);
    controller=null;
    toggleBusy(false);
  }
}
$('stop').onclick=()=>controller?.abort();
$('choose').onclick=()=>$('picker').click();
$('folderBtn').onclick=()=>$('folderPicker').click();
for(const id of ['picker','folderPicker']){
  $(id).onchange=e=>{
    const files=Array.from(e.target.files);
    e.target.value='';
    scanBatch(files,id==='folderPicker');
  };
}
$('clear').onclick=()=>{
  historyRows.length=0;
  byDigest.clear();
  $('search').value='';
  $('filter').value='all';
  $('content').replaceChildren();
  $('current').textContent='';
  $('results').replaceChildren();
  applyFilters();
  $('message').textContent='';
  $('empty').hidden=false;
  $('historyActions').hidden=true;
};
$('filter').onchange=applyFilters;
$('search').oninput=applyFilters;
$('exportBtn').onclick=()=>exportReport([...$('results').children].filter(item=>!item.hidden).map(item=>item.record));

window.addEventListener('dragover',e=>e.preventDefault());
window.addEventListener('drop',e=>e.preventDefault());
$('drop').ondragover=e=>{
  e.preventDefault();
  if(!controller)$('drop').classList.add('drag');
};
$('drop').ondragleave=e=>{
  if(!$('drop').contains(e.relatedTarget))$('drop').classList.remove('drag');
};
$('drop').ondrop=e=>{
  e.preventDefault();
  $('drop').classList.remove('drag');
  if(controller)return;
  if(Array.from(e.dataTransfer.items).some(i=>i.webkitGetAsEntry?.()?.isDirectory)){
    $('message').textContent='Use Choose folder to include nested files.';
    return;
  }
  scanBatch(Array.from(e.dataTransfer.files));
};

$('tryBtn').onclick=()=>{
  dialog('Try a sample','These harmless files go through the same checks as your own files.');
  for(const sample of [...examples,...formatSamples]){
    const b=button('','entry',()=>{
      $('modal').close();
      scanBatch([new File([sample.base64 ? Uint8Array.from(atob(sample.base64),c=>c.charCodeAt(0)) : sample.body],sample.name)]);
    });
    b.append(icon('doc'),label(sample.name,sample.hint),icon('back'));
    $('content').append(b);
  }
};
$('helpBtn').onclick=()=>{
  dialog('How to scan','Select files or a folder. The scanner reads their contents locally without launching them.');
  for(const [title,body] of [
    ['Step through','Single files only. Folders and batches scan automatically. Use Finish automatically to leave a pause. Pause after loading, the header check, fingerprint lookup and the first memory block. The percentage is per file. Each stage and each block count as one unit.'],
    ['Check hash','Paste a published SHA-256 value to look up a reference without handling its file. It does not scan your computer.'],
    ['Results','Expand a result for the SHA-256, file format and steps completed. Positions count from zero. The scanner reports the first match per marker.'],
    ['Scope','3,100 published SHA-256 hashes, three demo hashes and case-sensitive text markers. No unpacking, running-process inspection or proof of safety. 300 files per batch.'],
    ['File evidence','Review notes highlight unusual extensions or incomplete headers. A high entropy value can be normal for compressed data. ZIP inventory uses metadata only. Verify checksum compares your expected SHA-256 with the local digest.'],
    ['History','Filter by name, hash or format. Duplicates share a SHA-256 in this session. Export includes only the filtered rows.'],
    ['Privacy','Scan history clears on refresh. Custom rules may persist locally. Only an explicit export saves results.']
  ])$('content').append(node('strong','',title),node('p','',body));
};


