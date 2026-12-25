"""Run the installed cdx-ev CLI entry point sequentially in one interpreter."""
import contextlib,sys,json,os
from pathlib import Path
from cdxev.__main__ import main
d=Path(__file__).resolve().parent
os.chdir(d/'runs')
for line in sys.stdin:
 a,b,mode=json.loads(line)
 file=f'{a}_{b}_{mode}.json'
 sys.argv=['cdx-ev','merge',str(d/'cache'/(a+'.json')),str(d/'cache'/(b+'.json')),'-o',file]
 if mode.endswith('hier'):sys.argv.append('--hierarchical')
 with contextlib.redirect_stdout(sys.stderr):
  try:code=main()
  except SystemExit as e:code=e.code
 print(json.dumps(dict(left=a,right=b,mode=mode,file=file,merger_exit=int(code or 0))),flush=True)

