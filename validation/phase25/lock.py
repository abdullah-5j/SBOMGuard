"""Seal cohort, inputs, cases, comparator code and labels before running RC10."""
from prepare import cohort,read,d,v,root,sha,compact,bins
from collect import exclusions
from collections import Counter
from phase21_oracle import declarations
import datetime,json,zipfile
def files(row):
 return [d/'cache'/(row[k]+'.json') for k in ['left','right']]+[d/('runs' if 'merger_exit' in row else 'controls')/row['file']]
def verify_frozen():
 freeze=read(d/'freeze.json')
 assert sha(d/'protocol.md')==freeze['protocol']
 assert sha(d/'sbomguard.exe')==freeze['sha256']['sbomguard.exe']
 archive=next((d.parent/'Phase24/packages').glob('*source.zip'))
 assert sha(archive)==freeze['sha256'][archive.name]
 with zipfile.ZipFile(archive) as z:
  for name in z.namelist():
   if '/src/' in name or name.endswith(('Cargo.lock','Cargo.toml')):
    assert (d/'frozen'/name).read_bytes()==z.read(name),name
 assert (d/'phase25.rs').read_bytes()==(d/'frozen/SBOMGuard/crates/sbomguard-core/examples/phase25.rs').read_bytes()
def code():
 paths=list(d.glob('*.py'))+[d/'exclude.json']+[d/'protocol.md',d/'freeze.json',d/'sbomguard.exe',d/'phase25.rs',d/'phase25.exe',*d.glob('*.schema.json'),*d.glob('pool-*.json'),*v.glob('*.py'),d/'tools/syft.exe',d/'tools/trivy.exe',d/'tools/package-lock.json',bins['cdx'],bins['asm']]
 return {p.relative_to(root).as_posix():sha(p) for p in paths}
def check():
 verify_frozen()
 lock=read(d/'lock.json')
 assert all(sha(root/p)==h for p,h in lock['files'].items())
 assert sha(d/'labels.json')==lock['labels'] and sha(d/'cohort.json')==lock['cohort']
if __name__=='__main__':
 verify_frozen()
 assert not (d/'lock.json').exists()
 records=cohort(1)
 assert len(records)==100 and read(d/'wave1.json')['inputs']==records
 prior=exclusions()
 old=set(prior[1])
 for line in (d.parent/'Phase22/base.jsonl').open():
  old.update(json.loads(line)['key'].split(':'))
 assert not set(read(d/'exclude.json')[3]).intersection(r['repo_id'] for r in records)
 assert len({h for r in records for h in r['fingerprints']})==200
 assert not old.intersection(r['hash'] for r in records)
 for r in records:
  assert not list(declarations(read(d/'cache'/(r['id']+'.json')))),r['id']
  for f in r['files']:assert sha(d/'projects'/r['id']/f['file'])==f['sha256']
 compact(d/'cohort.json',dict(inputs=records,prior_counts=list(map(len,prior)),prior_document_hashes=len(old)))
 tasks=sum([read(d/f'wave{i}.json')['tasks'] for i in range(2)],[])
 assert len(tasks)==len({tuple(sorted([a,b])) for _,a,b in tasks})==120
 assert len(set(x for _,a,b in tasks for x in [a,b]))==100
 rows=[];purls=set()
 for i,a,b in tasks:
  c=read(d/'parts'/f'ctrl-{i}.json');m=read(d/'parts'/f'real-{i}.json')
  assert len(c)==13 and len(m)==6 and len({r['mode'] for r in m})==6
  assert sum(bool(r['truth']) for r in c)==10
  for r in c+m:
   assert (r['pair'],r['left'],r['right'])==(i,a,b)
   if r['scope']!='merger_error':
    p=files(r)[2];assert sha(p)==r['sha256']
    if 'merger_exit' in r and r['scope']!='unreadable':r['structural']=list(declarations(read(p)))
   purls.update(u for role,code,u in r.get('truth',[]))
   rows.append(r)
 assert len({r['file'] for r in rows})==2280
 assert len({r['sha256'] for r in rows if 'merger_exit' not in r})==1560
 urls=sorted(purls);indices={u:i for i,u in enumerate(urls)}
 for r in rows:
  if 'truth' in r:r['truth']=[[role,code,indices[u]] for role,code,u in r['truth']]
 compact(d/'labels.json',dict(cases=rows,purls=urls))
 compact(d/'lock.json',dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),files=code(),cohort=sha(d/'cohort.json'),labels=sha(d/'labels.json')))
 print(Counter(r['scope'] for r in rows),flush=True)
 check()

