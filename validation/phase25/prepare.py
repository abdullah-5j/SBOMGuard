from collect import d,exclusions,read,family,v
from phase15_labels import build,sha,compact
from phase11_labels import source,label
from study import schema_checker
from concurrent.futures import ThreadPoolExecutor,ProcessPoolExecutor
from collections import Counter
from itertools import combinations
from pathlib import Path
import hashlib,sys,json,subprocess,os,time
from mergers import run
root=d.parents[2]
bins=dict(cdx=root/'Tools/Windows/bin/cyclonedx-win-x64.exe',asm=root/'Tools/Windows/bin/sbomasm.exe',ev=Path(os.environ['TEMP'])/'SBOMGuard-17-f5abf3c6/ev/Scripts/python.exe')
def cohort(n):
 counts=[(20,17,9,4),(35,30,20,15)][n]
 out=[]
 names,docs,hashes=exclusions()
 for eco,k in zip(['go','rust','python','npm'],counts):
  rows=[json.loads(s) for s in (d/(eco+'.jsonl')).read_text().splitlines()]
  eligible=[r for r in rows if r['status']=='eligible']
  if len(eligible)<k:return
  for r in eligible[:k]:
   assert family(r['source']) not in names and r['hash'] not in docs and not hashes.intersection(r['fingerprints']),r['source']
   names.add(family(r['source']));docs.add(r['hash']);hashes.update(r['fingerprints'])
   assert sha(d/'cache'/(r['id']+'.json'))==r['hash']
   out.append(r)
 assert len({r['repo_id'] for r in out})==len(out)
 return out
def pairs(rows,num):
 def digest(a,b):return hashlib.sha256(('phase25/'+a+b).encode()).digest()
 choices={}
 for a,b in combinations(rows,2):
  if a['ecosystem']==b['ecosystem'] or a['generator']==b['generator']=='syft':continue
  if a['generator']=='syft' or (b['generator']!='syft' and digest(a['id'],b['id'])[0]%2):a,b=b,a
  choices[a['id'],b['id']]=(tuple(sorted([a['ecosystem'],b['ecosystem']])),digest(a['id'],b['id']))
 used,strata=Counter(),Counter()
 for _ in range(num):
  def cost(p):
   i,j=p;group,tie=choices[p]
   return max(used[i],used[j]),used[i]+used[j],strata[group],tie
  p=min(choices,key=cost);used.update(p);strata[choices.pop(p)[0]]+=1
  yield p
 assert len(used)==len(rows) and min(used.values())>=2
def controls(task):
 i,a,b=task
 fn=d/'parts'/f'ctrl-{i}.json'
 if not fn.exists():compact(fn,build((d,i,(a,b))))
def real(task):
 a,b,m=task
 return run((a,b,m,d/'runs',bins,d/'cache'))
def ev(jobs,n):
 data=''.join(json.dumps(x)+'\n' for x in jobs)
 with (d/f'ev{n}.log').open('wb') as log:
  res=subprocess.run([bins['ev'],'-B',d/'ev.py'],input=data.encode(),stdout=subprocess.PIPE,stderr=log,check=True)
 results=[json.loads(x) for x in res.stdout.splitlines()]
 assert len(results)==len(jobs)
 return results
def label_real(t):
 i,rows=t
 src=[source(d/'cache'/(rows[0][k]+'.json')) for k in ['left','right']]
 check=schema_checker(d)
 for row in rows:
  row['pair']=i
  if row['merger_exit']:row.update(scope='merger_error');continue
  p=d/'runs'/row['file']
  row['sha256']=sha(p)
  row.update(label(row,p,src,check))
 compact(d/'parts'/f'real-{i}.json',rows)
def prepare(n):
 for sub in ['parts','controls','runs']:(d/sub).mkdir(exist_ok=True)
 while not (allrows:=cohort(n)):time.sleep(12)
 old=read(d/f'wave{n-1}.json')['inputs'] if n else []
 rows=[r for r in allrows if r not in old]
 offset=len(old)*6//5
 tasks=[(offset+i,a,b) for i,(a,b) in enumerate(pairs(rows,len(rows)*6//5))]
 print('wave',n,len(rows),len(tasks),flush=True)
 compact(d/f'wave{n}.json',dict(inputs=allrows,tasks=tasks))
 def jobs(modes):return [(a,b,m) for i,a,b in tasks for m in modes if not (d/'parts'/f'real-{i}.json').exists()]
 with ProcessPoolExecutor(2) as pp,ThreadPoolExecutor(6) as tp:
  ctrls=[pp.submit(controls,t) for t in tasks]
  evjobs=jobs(['ev-flat','ev-hier'])
  er=[tp.submit(ev,evjobs[i::3],str(n)+'-'+str(i)) for i in range(3)]
  other=list(tp.map(real,jobs(['asm-flat','asm-hier','cdx-flat','cdx-hier'])))
  results=other+sum((j.result() for j in er),[])
  print('mergers',n,len(results),Counter(r['merger_exit'] for r in results),flush=True)
  compact(d/f'outputs{n}.json',results)
  for job in ctrls:job.result()
  batches=[]
  for i,a,b in tasks:
   batch=[r for r in results if r['left']==a and r['right']==b]
   if batch:
    assert len(batch)==6
    batches.append((i,batch))
  list(pp.map(label_real,batches))
 print('labeled',n,flush=True)
if __name__=='__main__':
 for i in range(2):prepare(i)

