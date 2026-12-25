from pathlib import Path
import sys, json, urllib.request, urllib.error, time, os, re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from phase15_collect import prior,family,FILES,generate,Inventory,schema_checker,sha
d=Path(__file__).resolve().parent
v=d.parents[2]/'Repository/validation'
def read(p):return json.loads(p.read_bytes())
def exclusions():
 return tuple(map(set,read(d/'exclude.json')[:3]))
def collect(eco,quota):
 names,docs,hashes=exclusions()
 chk=schema_checker(d)
 log=d/f'{eco}.jsonl'
 rows=[json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
 seen=set(r['repo_id'] for r in rows)|set(read(d/'exclude.json')[3])
 ok=[r for r in rows if r['status']=='eligible']
 for r in ok:
  names.add(family(r['source']));docs.add(r['hash']);hashes.update(r['fingerprints'])
 pool=[]
 for fn in sorted(d.glob(f'pool-{eco}-*.json')):
  for r in read(fn)['items']:
   if r['id'] in seen or r['full_name'].lower() in names:continue
   seen.add(r['id']);pool.append(r)
 def fetch(r):
  repo=r['full_name'];tag=r['default_branch'];name=eco+'-'+str(r['id'])
  row=dict(id=name,source=repo+'@'+tag,repo_id=r['id'],ecosystem=eco,files=[])
  folder=d/'projects'/name
  folder.mkdir(parents=True,exist_ok=True)
  def file(f):
   url=f'https://raw.githubusercontent.com/{repo}/{tag}/{f}'
   p=folder/f
   if not p.exists():
    with urllib.request.urlopen(url,timeout=15) as res:
     if res.geturl()!=url:raise ValueError('redirect')
     data=res.read(12000001)
     if len(data)>12000000:raise ValueError('oversize')
     if not data:raise ValueError('empty')
     p.write_bytes(data)
   row['files'].append(dict(file=f,url=url,sha256=sha(p)))
  try:
   a,b=FILES[eco]
   try:file(a)
   except urllib.error.HTTPError as e:
    if eco!='python' or e.code!=404:raise
    file('poetry.lock')
   file(b)
   assert {p.name for p in folder.iterdir()}=={x['file'] for x in row['files']}
   row['fingerprints']=[x['sha256'] for x in row['files']]
  except Exception as e: row['status']=str(e)[:120] or type(e).__name__
  return row
 with ThreadPoolExecutor(5) as workers,log.open('a',encoding='utf8') as out:
  for i in range(0,len(pool),12):
   if len(ok)>=quota:break
   for row in workers.map(fetch,pool[i:i+12]):
    if len(ok)>=quota:break
    name=row['id']
    if 'status' not in row:
     engine=('cyclonedx-npm' if eco=='npm' else 'syft' if eco in ('rust','python') and len(ok)<6 else 'trivy')
     row['generator']=engine
     dest=d/'cache'/(name+'.json')
     try:
      if family(row['source']) in names or hashes.intersection(row['fingerprints']):raise ValueError('overlap')
      proc=generate(d,d/'tools/trivy.exe',eco,engine,['fs'],dest,'projects/'+name)
      if proc.returncode:
       (d/(name+'.log')).write_bytes(proc.stderr)
       raise ValueError('generation')
      doc=read(dest)
      if doc['specVersion']!='1.6' or not chk.is_valid(doc):raise ValueError('schema')
      g=Inventory(dest)
      if not(g.root and g.root.get('bom-ref') in g.ids and len(g.nodes)==len(doc.get('components',[]))+1 and not doc.get('services') and not g.dangling and len(g.ids)==len(g.nodes) and not any('provides' in x for x in doc.get('dependencies',[]))):raise ValueError('structure')
      if len(g.nodes)>650 or len(g.references)<2:raise ValueError('size')
      reachable=g.paths(g.root['bom-ref'],set());c=Counter(g.labels.values())
      if engine!='syft' and sum(c[k]==1 for k in reachable)<4:raise ValueError('paths')
      if sha(dest) in docs:raise ValueError('duplicate')
      row.update(hash=sha(dest),nodes=len(g.nodes),edges=len(g.references),reachable=len(reachable),status='eligible')
      ok.append(row);names.add(family(row['source']));docs.add(row['hash']);hashes.update(row['fingerprints'])
     except Exception as e:row['status']=str(e)[:120] or type(e).__name__
    print(json.dumps(row),file=out,flush=True)
 print(eco,len(ok),flush=True)
if __name__=='__main__':
 (d/'cache').mkdir(exist_ok=True)
 with ThreadPoolExecutor(4) as workers:
  tasks=[workers.submit(collect,eco,int(num)) for eco,num in zip(['go','rust','python','npm'],sys.argv[1:]) if int(num)]
  for task in tasks:task.result()

