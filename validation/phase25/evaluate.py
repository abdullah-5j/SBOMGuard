"""Run the frozen core, verify CLI agreement on a systematic sample and score."""
from pathlib import Path
import gzip, subprocess, json, os, sys
from concurrent.futures import ProcessPoolExecutor
from collections import Counter
from phase09_audit import Inventory, ROLES
from phase11_score import pointer
from phase15_rescore import score
from phase13_run import body
from phase21_oracle import observed
from phase21_score import expected
from lock import check,files,d,read,sha,compact

def command_line(paths,raw):
 checks=0
 for flag,dec in zip([[],['--strict'],['--strict=graph'],['--strict=assembly']],raw["decisions"]):
  p=subprocess.run([d/'sbomguard.exe','verify',*paths,'--json',*flag],capture_output=True,timeout=180)
  rep=json.loads(p.stdout)
  assert rep.pop('documents') and body(rep)==raw['report'],paths
  assert rep['exit_code']==p.returncode==dec['exit_code']
  if 'decision' in rep:assert rep['decision']==dec
  checks+=1
 return checks

def signature(n):
 return (n.get('type'),n.get('group'),n.get('name'),n.get('version'),n.get('purl'),n.get('cpe'),
         tuple(sorted((x['alg'],x['content']) for x in n.get('hashes',[]))))

def placements(report,src,doc,path):
 # Real outputs lack planted occurrence IDs. Check only unique preserved raw signatures.
 source_counts=Counter(signature(n) for g,_ in src for n in g.nodes)
 dest=Inventory(path)
 ids={}
 for n in dest.nodes:ids.setdefault(signature(n),[]).append(n.get('bom-ref'))
 total,checked,bad=0,0,0
 for m in report['mappings']:
  chosen=m['candidates'][0] if m['status']=='exact' else m.get('selected')
  if not chosen:continue
  for s in m['sources']:
   total+=1
   n=pointer(src[ROLES.index(s['document'])][1],s['pointer'])
   k=signature(n)
   if source_counts[k]!=1 or len(ids.get(k,[]))!=1 or ids[k][0] not in dest.ids:continue
   checked+=1
   bad+=int(ids[k][0]!=chosen['bom_ref'] or pointer(doc,chosen['pointer'])['bom-ref']!=ids[k][0])
 return dict(real_committed=total,real_checkable=checked,real_conflicts=bad)

def audit(row,raw,src,p,urls,table):
 rep=raw['report']
 decisions=raw['decisions']
 assert rep['report_version']==5
 assert [x['policy'] for x in decisions]==['default','strict','strict_graph','strict_assembly']
 codes=[x['exit_code'] for x in decisions]
 record=dict(report=rep,default=codes[0],strict=codes[1])
 assert codes[:2]==[int(rep['verdict']=='Inconsistent'),int(rep['verdict']!='Pass')]
 result=score(row,record,src,p,urls)
 result.update(pair=row['pair'],graph=codes[2],assembly=codes[3],graph_reason=decisions[2]['reason'],
               assembly_reason=decisions[3]['reason'],root_checks=0,wrong_roots=0,disputed_commits=0,
               disputed_wrong=0,isolated=not table[row['right']]['reachable'],enriched=row.get('enriched',False))
 for field in ('generator','ecosystem'):
  result[field+'s']=' + '.join(sorted(table[row[k]][field] for k in ['left','right']))
 actual=Counter(observed({'code':f['code'],'finding':f}) for f in rep['findings'] if f['code'] in ('SG010','SG011','SG012'))
 truth=expected(row.get('structural',[]))
 result.update(struct_tp=(truth & actual).total(),struct_fp=(actual-truth).total(),struct_fn=(truth-actual).total())
 if row['scope']=='unreadable':return result
 doc=read(p)
 if result['real']:result.update(placements(rep,src,doc,p))
 if row['scope']!='scored':return result
 for m in rep['modules']:
  i=ROLES.index(m['document']);prov=m.get('provenance')
  if prov:
   result['root_checks']+=1
   result['wrong_roots']+=int(pointer(doc,prov['boundary'])['bom-ref']!=row['roots'][1-i])
  for ref in (m['merged_root'],prov and prov['merged_anchor']):
   if ref:
    result['root_checks']+=1
    result['wrong_roots']+=int(not(ref['document']=='merged' and pointer(doc,ref['pointer'])['bom-ref']==ref['bom_ref']==row['roots'][i]))
 if row['mode']=='duplicate':
  for m in rep['mappings']:
   for s in m['sources']:
    if s['document']!='source_a' or not s['pointer'].startswith('/components/'):continue
    if 'sg11-a-'+str(1+int(s['pointer'].split('/')[-1]))!=row['competing']:continue
    hit=m['candidates'][0] if m['status']=='exact' else m['selected']
    if hit:
     result['disputed_commits']+=1
     result['disputed_wrong']+=int(hit['bom_ref']!=row['competing'])
 return result

def worker(index):
 labels=read(d/'labels.json');urls=labels['purls']
 table={r['id']:r for r in read(d/'cohort.json')['inputs']}
 proc=subprocess.Popen([d/'phase25.exe'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
 try:
  for i in range(index,120,5):
   dest=d/'results'/f'{i:03}.json'
   if dest.exists():continue
   group=labels['cases'][i*19:i*19+19]
   src=[(Inventory(p),read(p)) for p in files(group[0])[:2]]
   batch=[]
   for row in group:
    assert row['pair']==i
    paths=files(row)
    if row['scope']=='merger_error':
     batch.append(dict(file=row['file'],mode=row['mode'],pair=i,real=True,scope='merger_error'))
     continue
    p=paths[-1]
    assert sha(p)==row['sha256']
    archive=d/'reports'/(p.name+'.gz')
    if archive.exists():
     data=gzip.decompress(archive.read_bytes())
    else:
     proc.stdin.write((json.dumps(list(map(str,paths)))+'\n').encode());proc.stdin.flush()
     data=proc.stdout.readline()
     if not data:raise RuntimeError('Runner stopped '+p.name)
     archive.write_bytes(gzip.compress(data,compresslevel=1,mtime=0))
    raw=json.loads(data)
    if 'error' in raw:
     batch.append(dict(file=p.name,pair=i,mode=row['mode'],real='merger_exit' in row,scope='input_error',
                       missed=len(row.get('truth',[])),error=raw['error'][:160]))
     continue
    cli=command_line(paths,raw) if i in [0,60,119] else 0
    result=audit(row,raw,src,p,urls,table)
    result.update(cli=cli,report_sha256=sha(archive))
    batch.append(result)
   compact(dest,batch)
   if i%25==0:print('scored pair',i,flush=True)
 finally:
  proc.stdin.close()
  assert proc.wait()==0

if __name__=='__main__':
 check()
 for sub in ['reports','results']:(d/sub).mkdir(exist_ok=True)
 with ProcessPoolExecutor(5) as pool:list(pool.map(worker,range(5)))
 check()
 print('complete')

