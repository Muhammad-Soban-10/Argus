"""Reproduce the research catalog from two local metadata files only.
Pass a directory holding motif_dataset.jsonl and motif_families.csv.
Never fetches, reads or executes malware. See docs/MOTIF-LICENSE.md.
"""
import csv, json, re, hashlib, sys
from pathlib import Path
src = Path(__file__).resolve().parent
data = Path(sys.argv[1])
for filename,expected in [
 ('motif_dataset.jsonl','607f524246f903fd6d60582032384f20b24a7a10d6b7183c597ecb6d65d57c47'),
 ('motif_families.csv','b29fcd6baea7a4ef1ff4c87e76f845262c1a35a41cb5e8030582a52dc4c28d4c')]:
    if hashlib.sha256((data/filename).read_bytes()).hexdigest()!=expected:
        raise ValueError('Unexpected metadata revision: '+filename)

# Retain a broad category only when the research description supports it.
def category(description):
    text = description.lower()
    terms = [
        ('banking trojan','Banking trojan'), ('disk wiper','Disk wiper'),
        ('ransomware','Ransomware'), ('remote access trojan','Remote access trojan'),
        ('rat','Remote access tool'), ('backdoor','Backdoor'),
        ('info stealer','Information stealer'),('infostealer','Information stealer'),
        ('keylogger','Keylogger'), ('downloader','Downloader'),
        ('dropper','Dropper'), ('trojan','Trojan'), ('worm','Worm'),
        ('irc bot','IRC bot'), ('ddos bot','DDoS bot'), ('botnet','Botnet'),
        ('spyware','Spyware'),('rootkit','Rootkit'), ('adware','Adware'),
        ('cryptominer','Cryptominer'),('atm malware','ATM malware')]
    for term,label in terms:
        if re.match(r'^(?:(?:commercial|modular|targeted|small|sophisticated|open-source|multi-stage|delphi|\.net|c\+\+|iis|custom|simple|windows) )?'+term+r'\b',text):
            return label
    return 'Type unclassified'

db=json.loads((src/'base.json').read_text())
descriptions={}
with (data/'motif_families.csv').open(encoding='latin1') as f:
    for row in csv.DictReader(f):
        descriptions[row['Aliases'].split('/')[0]]=row['Description']
names={'netsupport':'NetSupport RAT','danabot':'DanaBot','wannacry':'WannaCry',
       'ryuk':'Ryuk','emotet':'Emotet','trickbot':'TrickBot','locky':'Locky',
       'shamoon':'Shamoon','agenttesla':'Agent Tesla','darkside':'DarkSide'}
known={h['hash'] for h in db['hashes']}
labels={}
for line in (data/'motif_dataset.jsonl').open(encoding='utf-8'):
    row=json.loads(line)
    key=row['sha256'].lower()
    tag=row['aliases'][0]
    if not re.fullmatch('[a-f0-9]{64}',key) or key in known:
        raise ValueError('Invalid or repeated SHA-256')
    if row['reported_hash'].lower() not in [key,row['md5'],row['sha1']]:
        raise ValueError('Inconsistent source record')
    if labels.setdefault(row['label'],tag)!=tag:
        raise ValueError('Inconsistent family label')
    known.add(key)
    db['hashes'].append(dict(hash=key,family=names.get(tag,tag[0].upper()+tag[1:]),
       type=category(descriptions[tag]),source='MOTIF / '+row['report_source']+' / '+row['report_date'],
       url='https://arxiv.org/abs/2111.15031',size=row['general']['size']))
assert len(labels)==454 and len(known)==3103
db['hashes'].sort(key=lambda row:row['hash'])
(src/'signatures.json').write_text(json.dumps(db,ensure_ascii=True,indent=1)+'\n',encoding='ascii')
print('Published:',len(known)-3,'Family labels:',len(set(x['family'] for x in db['hashes'] if not x.get('demo'))))
