import json,time,urllib.request,urllib.parse
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
d=Path(__file__).resolve().parent
def page(item):
 eco,lang,no=item
 fn=d/f'pool-{eco}-{no}.json'
 if fn.exists():return
 q=f'language:{lang} stars:30..149 fork:false archived:false pushed:>2025-01-01'
 u="https://api.github.com/search/repositories?"+urllib.parse.urlencode(dict(q=q,sort="stars",order="desc",per_page=100,page=no))
 for attempt in range(4):
  try:
   with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"SBOMGuard-study"}),timeout=35) as f:data=json.load(f)
   items=[{k:x[k] for k in ['full_name','default_branch','id','fork','archived']} for x in data['items'] if not x['fork'] and not x['archived']]
   fn.write_text(json.dumps(dict(url=u,items=items),indent=1))
   print(fn.name,len(items),flush=True)
   return
  except Exception as e:
   print(eco,no,str(e)[:160],flush=True)
   time.sleep(22 if getattr(e,'code',0) in (403,429) else 3)
if __name__=='__main__':
 items=[(e,l,i) for i in range(1,9) for e,l in [('go','Go'),('rust','Rust'),('python','Python'),('npm','JavaScript')] if i <= {'go':1,'rust':2,'python':3,'npm':2}[e]]
 with ThreadPoolExecutor(3) as pool:list(pool.map(page,items))
