// Session-only evidence. The byte preview stays out of all reports.
function verifyChecksum(row) {
  dialog('Verify checksum','Compare against an expected SHA-256 from a trusted source. A match confirms identical bytes only.');
  const input=node('textarea');
  input.id='expected';input.rows=3;input.placeholder='Expected SHA-256';
  input.setAttribute('aria-label','Expected SHA-256');
  const status=node('p','');
  status.setAttribute('role','status');
  input.oninput=()=>{
    const value=input.value.trim().toLowerCase();
    status.textContent=!value?'':!/^[a-f0-9]{64}$/.test(value)?'Enter 64 hexadecimal characters.':
      value===row.digest?'Checksums match.':'Different checksums.';
  };
  $('content').append(node('strong','',safeDisplay(row.name)),node('code','digest',row.digest),input,status);
  input.focus();
}
function evidencePanel(row) {
  const box = node('section','evidence');
  const info = row.profile;
  for (const note of info.notes) box.append(node('p','observation',note));
  const facts = node('dl','facts');
  const items = [['Detected format',row.format], ['File size',row.size.toLocaleString('en-US')+' bytes'],
    ['Byte entropy', row.stats.entropy === null ? '—' : row.stats.entropy.toFixed(3)+' bits / byte'],
    ...info.fields];
  for (const [key,value] of items) {
    const fact = node('div');
    fact.append(node('dt','',key),node('dd','',value));
    facts.append(fact);
  }
  box.append(facts);
  const digest = node('div','fingerprint');
  digest.append(node('small','','SHA-256'),button('Verify checksum','link',()=>verifyChecksum(row)));
  box.append(digest,node('code','digest',row.digest));
  function disclosure(title) {
    const part = node('details','trace');
    part.append(node('summary','',title));box.append(part);
    return part;
  }
  function table(part, columns, rows) {
    const t=node('table','inventory');
    for (const [i,row] of [columns,...rows].entries()) {
      const tr=node('tr');
      for (const value of row) tr.append(node(i?'td':'th','',value));
      t.append(tr);
    }
    part.append(t);
  }
  if (info.archive) {
    const {count,entries} = info.archive;
    const part=disclosure('Archive inventory · '+count+' entries');
    part.append(node('p','','Showing '+entries.length+' metadata records. Sizes are declared by the archive. No entries were opened.'));
    table(part,['Name','Packed','Original'],entries.map(e=>[e.name+(e.encrypted?' · encrypted':''),sizeLabel(e.packed),sizeLabel(e.size)]));
  }
  if (info.sections) {
    const part=disclosure('PE section table · '+info.sections.length);
    table(part,['Section','File offset','Raw size'],info.sections.map(s=>[s.name||'—',s.offset,sizeLabel(s.size)]));
  }
  if (row.size) {
    const bytes=disclosure('Byte distribution & hex preview');
    const chart=node('div','bands');
    const max=Math.max(...row.stats.bands);
    row.stats.bands.forEach((value,i)=>{
      const range=i.toString(16).toUpperCase();
      const text=range+'0–'+range+'F · '+value.toLocaleString('en-US')+' bytes';
      const bar=node('meter');bar.max=max;bar.value=value;bar.title=text;
      bar.setAttribute('aria-label',text);
      chart.append(bar);
    });
    bytes.append(chart,node('p','',row.stats.distinct+' distinct byte values. Each bar covers 16 values, from 00 to FF. Entropy measures byte diversity, not safety.'));
    const lines=[];
    for (let p=0;p<row.preview.length;p+=8) {
      lines.push(p.toString(16).padStart(4,'0')+'   '+row.preview.slice(p,p+8).map(b=>b.toString(16).padStart(2,'0')).join(' '));
    }
    bytes.append(node('small','','First '+row.preview.length+' bytes · hexadecimal offsets'),node('pre','hex',lines.join('\n')));
  }
  return box;
}

function applyFilters() {
  const query=$('search').value.toLowerCase().trim(), mode=$('filter').value;
  let shown=0;
  for (const item of $('results').children) {
    const r=item.record;
    const include = mode==='all' || (mode==='matches' && (r.identity || r.hits.length)) ||
      (mode==='notes' && r.profile?.notes.length) || (mode==='copies' && r.duplicate) ||
      (mode==='incomplete' && r.error);
    item.hidden=!(include && (!query || [r.name,r.digest,r.format,typeLabel(r)].some(x=>x.toLowerCase().includes(query))));
    if (!item.hidden) shown++;
  }
  $('listed').textContent=shown+' / '+historyRows.length;
  $('noResults').hidden=shown!==0 || !historyRows.length;
  $('refine').hidden=!historyRows.length;
}

const byDigest=new Map();
function registerResult(item,r) {
  item.record=r;
  if (!r.error && r.digest) {
    const group=byDigest.get(r.digest)||[];
    group.push(item);
    byDigest.set(r.digest,group);
    if (group.length>1) {
      for (const member of group) {
        member.record.duplicate=true;
        member.querySelector('.copyBadge').textContent=' · '+group.length+' identical files';
      }
    }
  }
  applyFilters();
}
