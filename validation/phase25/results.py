"""Recount locked reports, with path-unscorable outputs kept separate."""
from collections import Counter
import csv,json
from lock import check,d,read,sha,files
from phase11_score import summary

def metrics(rows):
 scored=[r for r in rows if r['scope']=='scored']
 ok=[r for r in rows if 'verdict' in r]
 pos=[r for r in scored if r['actual']]
 neg=[r for r in scored if not r['actual']]
 base=summary(ok)
 base.update(attempts=len(rows),scope_counts=dict(Counter(r['scope'] for r in rows)),
             fully_detected=sum(r['tp']>0 and not r['fn'] for r in pos),
             any_hit=sum(bool(r['tp']) for r in pos),missed_on_error=sum(r.get('missed',0) for r in rows),
             changed=len(pos),path_negative=len(neg),unique_pairs=len({r['pair'] for r in rows}),
             pairs_with_misses=len({r['pair'] for r in scored if r['fn']}),
             schema_valid_scored=sum(r['valid'] for r in scored))
 for key in ['default','strict','graph','assembly']:
  base[key]=dict(all=sum(r[key] for r in ok),changed=sum(r[key] for r in pos),
                 negative=sum(r[key] for r in neg),unscored=sum(r[key] for r in ok if r['scope']!='scored'))
 for k in ['cli','context_selections','root_checks','wrong_roots','disputed_commits','disputed_wrong',
           'struct_tp','struct_fp','struct_fn','real_committed','real_checkable','real_conflicts']:
  base[k]=sum(r.get(k,0) for r in rows)
 return base

def groups(rows,key):
 return {k:metrics([r for r in rows if r.get(key)==k]) for k in sorted(set(r[key] for r in rows if key in r))}

def save():
 check()
 rows=sum((read(d/'results'/f'{i:03}.json') for i in range(120)),[])
 labels=read(d/'labels.json')['cases']
 hashes={}
 for r,l in zip(rows,labels,strict=True):
  assert r['file']==l['file']
  if l['scope']!='merger_error':
   assert sha(files(l)[-1])==l['sha256']
   h=sha(d/'reports'/(r['file']+'.gz'))
   if 'report_sha256' in r:assert r['report_sha256']==h
   hashes[r['file']]=h
   assert len(l.get('truth',[]))==r.get('tp',0)+r.get('fn',0)+r.get('missed',0)
 for row in read(d/'cohort.json')['inputs']:assert sha(d/'cache'/(row['id']+'.json'))==row['hash']
 controls=[r for r in rows if not r['real']]
 real=[r for r in rows if r['real']]
 changes=[r for r in controls if r['mode'] not in ['clean','wrapper','duplicate']]
 assert (len(rows),len(controls),len(changes),len(real))==(2280,1560,1200,720)
 stats=dict(controls=metrics(controls),mutations=metrics(changes),real=metrics(real),
            modes=groups(rows,'mode'),generators=groups(controls,'generators'),
            ecosystems=groups(controls,'ecosystems'),real_eco=groups(real,'ecosystems'),
            valid_real=metrics([r for r in real if r.get('valid')]),
            invalid_real=metrics([r for r in real if r.get('valid')==False]))
 for name,obj in [('summary',stats),('reports-index',hashes),('cases',rows)]:
  (d/(name+'.json')).write_text(json.dumps(obj,indent=1)+'\n')
 with (d/'ledger.csv').open('w',newline='',encoding='utf8') as f:
  fields='pair left right file mode ecosystems generators scope valid verdict default strict graph assembly tp fp fn missed assignments wrong wrong_roots real_checkable real_conflicts struct_tp struct_fp struct_fn codes'.split()
  w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
  w.writeheader()
  for r in rows:w.writerow(dict(r,wrong=len(r['wrong']) if 'wrong' in r else '',codes=json.dumps(r.get('codes',{}))))
 print('Final',len(rows),'cases',len(hashes),'reports')
if __name__=='__main__':save()

