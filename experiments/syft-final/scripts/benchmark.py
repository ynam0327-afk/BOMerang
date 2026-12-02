"""Plan or run frozen local directory comparisons; never build upstream projects."""
import argparse, datetime, hashlib, json, os, platform, re, shutil, signal, statistics, subprocess, sys, time, zipfile
from pathlib import Path, PurePosixPath
from compare import normalize

BASE=Path(__file__).resolve().parents[1]
ROOT=BASE.parents[1]

def sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  while chunk:=f.read(1024*1024):h.update(chunk)
 return h.hexdigest()

def read(path):return json.loads(path.read_text(encoding='utf-8-sig'))
def put(path,data):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('x',encoding='utf-8') as f:json.dump(data,f,ensure_ascii=False,indent=2)
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()

def valid_name(name):
 if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}',name) or name in {'.','..'}:raise ValueError('Use a simple run ID')
 return name

def process(folder,label,argv,env,timeout):
 started=now();tick=time.perf_counter();code=None;error=None
 put(folder/(label+'.started.json'),{'argv':list(map(str,argv)),'cwd':str(ROOT),'started_utc':started})
 with (folder/(label+'.stdout')).open('xb') as out,(folder/(label+'.stderr')).open('xb') as err:
  try:
   child=subprocess.Popen(list(map(str,argv)),cwd=ROOT,env=env,stdout=out,stderr=err,start_new_session=os.name!='nt')
   try:code=child.wait(timeout=timeout)
   except subprocess.TimeoutExpired:
    error='timeout'
    if os.name=='nt':subprocess.run(['taskkill','/PID',str(child.pid),'/T','/F'],capture_output=True)
    else:os.killpg(child.pid,signal.SIGKILL)
    child.wait(timeout=15)
  except (OSError,subprocess.TimeoutExpired) as e:error=(error or 'start_error')+': '+str(e)
 record={'argv':list(map(str,argv)),'cwd':str(ROOT),'started_utc':started,'finished_utc':now(),
         'seconds':time.perf_counter()-tick,'exit_code':code,'error':error,
         'environment_overrides':{k:env[k] for k in ['PYTHONPATH','PYTHONIOENCODING','PYTHONDONTWRITEBYTECODE','SYFT_CHECK_FOR_APP_UPDATE','GRYPE_DB_AUTO_UPDATE']},
         'cache':'uncontrolled; classify cold/warm before performance claims','network':'BOMerang online PyPI; Java resolution off; Syft enrichment off'}
 put(folder/(label+'.command.json'),record)
 return record

def materialize(row,scope,dest):
 evidence=row.get('evidence_id',row['id'])
 candidates=[BASE/'inputs/archives'/f'{i}-{row["commit"]}.zip' for i in [row['id'],evidence]]
 archive=next((p for p in candidates if p.exists()),None)
 if archive is None:raise ValueError('Restore archive first: python scripts/restore.py '+row['id'])
 if sha(archive)!=row['zip_sha256']:raise ValueError('Archive hash mismatch')
 if sha(BASE/row['scope_manifest'])!=row['scope_manifest_sha256']:raise ValueError('Scope manifest hash mismatch')
 dest.mkdir(parents=True,exist_ok=False);files=[];omitted=[]
 with zipfile.ZipFile(archive) as z:
  entries={str(PurePosixPath(*PurePosixPath(i.filename).parts[1:])):i for i in z.infolist() if not i.is_dir()}
  expected={r['path']:r for r in scope['included_manifests']}
  for rel in scope['included_files']:
   p=PurePosixPath(rel)
   if p.is_absolute() or '..' in p.parts or ':' in rel or '\\' in rel:raise ValueError('Unsafe archive path')
   item=entries[rel]
   if ((item.external_attr>>16)&0o170000)==0o120000:omitted.append(rel);continue
   data=z.read(item);digest=hashlib.sha256(data).hexdigest()
   if rel in expected and digest!=expected[rel]['sha256']:raise ValueError('Declaration hash mismatch: '+rel)
   target=dest/rel;target.parent.mkdir(parents=True,exist_ok=True)
   with target.open('xb') as out:out.write(data)
   files.append({'path':rel,'bytes':len(data),'sha256':digest})
 return {'id':row['id'],'commit':row['commit'],'archive_sha256':row['zip_sha256'],'scope_sha256':row['scope_manifest_sha256'],
         'files':files,'omitted_symlinks':omitted,'root':str(dest),'prepared_utc':now()}

def input_valid(dest,seal):
 actual={p.relative_to(dest).as_posix() for p in dest.rglob('*') if p.is_file()}
 return actual=={r['path'] for r in seal['files']} and all(sha(dest/r['path'])==r['sha256'] for r in seal['files'])

def reusable(folder):
 try:
  result=read(folder/'result.json')
  return result['status']=='success' and all(sha(folder/r['path'])==r['sha256'] for r in result['artifacts'])
 except (OSError,KeyError,ValueError):return False

def differences(bomerang,syft):
 output=[]
 for eco in ['maven','pypi']:
  for layer in ['graph','lock_observation','declaration']:
   b=[r for r in bomerang if r['ecosystem']==eco and r['layer']==layer];s=[r for r in syft if r['ecosystem']==eco]
   for dimension in ['name','name_version']:
    def key(r):
     return (eco,r['normalized_name']) if dimension=='name' else (eco,r['normalized_name'],r['resolved_version'])
    bk={key(r) for r in b};sk={key(r) for r in s}
    output.append({'ecosystem':eco,'bomerang_layer':layer,'dimension':dimension,'bomerang':len(bk),'syft':len(sk),
      'intersection':sorted(bk&sk,key=str),'bomerang_only':sorted(bk-sk,key=str),'syft_only':sorted(sk-bk,key=str),
      'meaning':'reported-identity set difference only; no accuracy score; version evidence retained separately'})
 return output

def commands(folder,source,java_classes):
 return {
  'dependency':[sys.executable,'-B',ROOT/'integrated_parser.py',source,'--java-classes',java_classes],
  'sbom':[sys.executable,'-B',ROOT/'cyclonedx_converter.py',folder/'dependency.stdout','-o',folder/'bomerang.cdx.json'],
  'syft':[shutil.which('syft') or 'syft','scan','dir:'+str(source),'-c',folder/'syft.yaml','-o','syft-json='+str(folder/'syft.json'),'-o','cyclonedx-json='+str(folder/'syft.cdx.json'),'-vv']}

def class_identity(manifest=None):
 expected=read(BASE/'environment.json')
 if manifest:
  selected=read(manifest)
  if selected.get('source_commit')!=expected['bomerang_commit']:raise ValueError('Java baseline must identify frozen source commit')
  hashes=selected['java_classes_hashes']
  if not hashes or any(not rel.startswith('target/classes/') or '..' in Path(rel).parts or not rel.endswith('.class') or not re.fullmatch('[0-9a-f]{64}',digest) for rel,digest in hashes.items()):raise ValueError('Invalid Java baseline manifest')
  return hashes
 return expected['java_classes_hashes']

def preflight(java_classes,java_manifest=None):
 expected=read(BASE/'environment.json')
 for rel,digest in expected['source_hashes'].items():
  if sha(ROOT/rel)!=digest:raise ValueError('Frozen source mismatch: '+rel)
 for rel,digest in class_identity(java_manifest).items():
  p=java_classes/Path(rel).relative_to('target/classes')
  if not p.exists() or sha(p)!=digest:raise ValueError('Pilot Java binary identity unavailable: provide --java-classes with reviewed matching classes. No automatic build.')
 syft=shutil.which('syft')
 if not syft:raise ValueError('Install pinned Syft 1.55.0 separately')
 version=subprocess.check_output([syft,'version'],text=True,timeout=30)
 if not any(line.split()==['Version:','1.55.0'] for line in version.splitlines()):raise ValueError('Expected Syft 1.55.0')

def trial(row,folder,source,seal,env,timeout,java_classes):
 folder.mkdir(parents=True,exist_ok=False)
 put(folder/'input-manifest.json',seal)
 (folder/'syft.yaml').write_text('check-for-app-update: false\n',encoding='utf-8')
 argv=commands(folder,source,java_classes);records=[];issues=[];normalized={}
 dep=process(folder,'dependency',argv['dependency'],env,timeout);records.append(dep)
 if dep['exit_code']==0:
  try:
   graph=read(folder/'dependency.stdout');normalized['bomerang']=normalize(graph,'bomerang')
   put(folder/'bomerang.normalized.json',{'raw':'dependency.stdout','raw_sha256':sha(folder/'dependency.stdout'),'packages':normalized['bomerang']})
   put(folder/'diagnostics.json',{'declaration_errors':graph.get('declaration_errors',[]),'conflicts':graph.get('dependency_conflicts',[]),'parser_logs':graph.get('parser_logs',[]),'unconfirmed':[r for r in normalized['bomerang'] if r['version_status']!='confirmed']})
   records.append(process(folder,'sbom',argv['sbom'],env,timeout))
  except (ValueError,KeyError,TypeError) as e:issues.append('BOMerang output: '+str(e))
 syft=process(folder,'syft',argv['syft'],env,timeout);records.append(syft)
 if syft['exit_code']==0:
  try:
   normalized['syft']=normalize(read(folder/'syft.json'),'syft')
   put(folder/'syft.normalized.json',{'raw':'syft.json','raw_sha256':sha(folder/'syft.json'),'packages':normalized['syft']})
  except (ValueError,KeyError,TypeError,OSError) as e:issues.append('Syft output: '+str(e))
 if len(normalized)==2:put(folder/'set-differences.json',differences(normalized['bomerang'],normalized['syft']))
 unchanged=input_valid(source,seal)
 if not unchanged:issues.append('Input changed during analysis')
 for filename in ['bomerang.cdx.json','syft.cdx.json','syft.json']:
  try:
   value=read(folder/filename)
   if not isinstance(value,dict):raise ValueError('Expected JSON object')
  except (OSError,ValueError) as e:issues.append(filename+': '+str(e))
 success=len(records)==3 and all(r['exit_code']==0 and not r['error'] for r in records) and not issues
 artifacts=[{'path':p.relative_to(folder).as_posix(),'sha256':sha(p)} for p in sorted(folder.iterdir()) if p.is_file()]
 result={'id':row['id'],'commit':row['commit'],'status':'success' if success else 'failed','input_unchanged':unchanged,'issues':issues,
   'stages':records,'artifacts':artifacts,'accuracy':'N/A: incomplete independent truth','timing_label':'online uncontrolled-cache measurement; not controlled performance benchmark'}
 put(folder/'result.json',result)
 return result

def summarize(run):
 records=[]
 for folder in sorted(run.glob('*/rep-*/attempt-*')):
  if not folder.is_dir():continue
  p=folder/'result.json'
  if p.exists():
   result=read(p);records.append({'path':p.relative_to(run).as_posix(),'id':result['id'],'status':result['status'],'stages':result['stages']})
  else:records.append({'path':p.relative_to(run).as_posix(),'id':folder.parents[1].name,'status':'interrupted_or_running','stages':[read(p) for p in sorted(folder.glob('*.command.json'))]})
 stats=[]
 for ident in sorted({r['id'] for r in records}):
  for stage in ['dependency','sbom','syft']:
   stages=[]
   for r in records:
    if r['id']==ident:
     folder=run/Path(r['path']).parent;path=folder/(stage+'.command.json')
     if path.exists():stages.append(read(path))
   good=[s['seconds'] for s in stages if s['exit_code']==0 and not s['error']]
   stats.append({'id':ident,'stage':stage,'successful_attempts':len(good),'failed_attempts':sum(s['exit_code']!=0 or bool(s['error']) for s in stages),
    'timeouts':sum(s['error']=='timeout' for s in stages),'median':statistics.median(good) if good else None,'min':min(good) if good else None,'max':max(good) if good else None,
    'population_stddev':statistics.pstdev(good) if good else None,'successful_times':good})
 latest=[]
 for repetition in sorted(run.glob('*/rep-*')):
  attempts=sorted(repetition.glob('attempt-*'))
  if attempts and reusable(attempts[-1]):latest.append(attempts[-1])
 final_stats=[]
 for ident in sorted({r['id'] for r in records}):
  for stage in ['dependency','sbom','syft']:
   times=[read(p/(stage+'.command.json'))['seconds'] for p in latest if p.parents[1].name==ident and (p/(stage+'.command.json')).exists()]
   final_stats.append({'id':ident,'stage':stage,'successful_repetitions':len(times),'median':statistics.median(times) if times else None,'min':min(times) if times else None,'max':max(times) if times else None,'population_stddev':statistics.pstdev(times) if times else None})
 path=run/'summaries'/('summary-'+str(len(list((run/'summaries').glob('*.json')))+1).zfill(4)+'.json')
 put(path,{'attempts':records,'stage_statistics_including_all_attempts':stats,'stage_statistics_latest_success_per_repetition':final_stats,
           'note':'All retries/failures retained. Latest intact successful attempt per repetition summarized separately. Online/uncontrolled cache; no final accuracy.'})
 return path

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['plan','run','summarize']);p.add_argument('--ids',nargs='+');p.add_argument('--run',default='final-001');p.add_argument('--repetitions',type=int,default=3);p.add_argument('--timeout',type=int,default=900);p.add_argument('--resume',action='store_true');p.add_argument('--execute',action='store_true');p.add_argument('--java-classes',type=Path,default=ROOT/'target/classes');p.add_argument('--java-manifest',type=Path);a=p.parse_args()
 valid_name(a.run)
 if a.repetitions<1 or a.timeout<1:p.error('Positive repetitions and timeout required')
 rows=read(BASE/'repositories.json');ids=set(a.ids or [r['id'] for r in rows]);known={r['id'] for r in rows}
 if ids-known:p.error('Unknown IDs: '+str(ids-known))
 rows=[r for r in rows if r['id'] in ids];run=BASE/'runs'/a.run
 if a.action=='summarize':print(summarize(run));return
 if a.action=='plan':
  print(json.dumps({'executed':False,'run':a.run,'repetitions':a.repetitions,'timeout':a.timeout,'records':[{'id':r['id'],'commit':r['commit'],'zip_sha256':r['zip_sha256'],'scope':r['scope_manifest'],'scope_sha256':r['scope_manifest_sha256'],'commands':{k:list(map(str,v)) for k,v in commands(run/r['id']/'rep-N/attempt-N',BASE/'inputs/scoped'/a.run/r['id'],a.java_classes).items()}} for r in rows]},ensure_ascii=False,indent=2));return
 if not a.execute:p.error('run requires --execute; planning does not execute analysis')
 preflight(a.java_classes,a.java_manifest)
 spec={'repositories':[{k:r[k] for k in ['id','commit','zip_sha256','scope_manifest_sha256']} for r in rows],'repetitions':a.repetitions,'timeout':a.timeout,'java_class_hashes':class_identity(a.java_manifest),
       'host':{'python':sys.version,'platform':platform.platform(),'architecture':platform.machine()},'runner_sha256':sha(Path(__file__))}
 if run.exists():
  if not a.resume:raise FileExistsError('Run exists; choose new ID or --resume')
  if read(run/'run-spec.json')!=spec:raise ValueError('Resume configuration mismatch')
 else:run.mkdir(parents=True);put(run/'run-spec.json',spec)
 env={k:v for k,v in os.environ.items() if not k.startswith(('SYFT_','GRYPE_'))};env.update(PYTHONPATH=os.pathsep.join([str(ROOT),str(ROOT/'python-security-integration')]),PYTHONDONTWRITEBYTECODE='1',PYTHONIOENCODING='utf-8',SYFT_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_AUTO_UPDATE='false')
 failed=0
 try:
  for row in rows:
   ident=row['id'];source=BASE/'inputs/scoped'/a.run/ident;seal_path=run/ident/'sealed-input.json'
   try:
    if seal_path.exists():
     seal=read(seal_path)
     source=Path(seal['root'])
     if not input_valid(source,seal):raise ValueError('Input mismatch on resume')
    else:
     if source.exists():
      n=1
      while source.exists():source=BASE/'inputs/scoped'/a.run/(ident+'-preparation-'+str(n));n+=1
     seal=materialize(row,read(BASE/row['scope_manifest']),source);put(seal_path,seal)
    for rep in range(1,a.repetitions+1):
     parent=run/ident/f'rep-{rep:02}';attempts=sorted(parent.glob('attempt-*'))
     if attempts and reusable(attempts[-1]):continue
     folder=parent/('attempt-'+str(len(attempts)+1).zfill(3))
     result=trial(row,folder,source,seal,env,a.timeout,a.java_classes)
     failed+=result['status']!='success';print(ident,rep,result['status'],flush=True)
   except (OSError,ValueError,KeyError) as e:
    failed+=1;path=run/ident/('preparation-error-'+str(len(list((run/ident).glob('preparation-error-*')))+1)+'.json');put(path,{'error':str(e),'time':now()})
 finally:print(summarize(run))
 if failed:raise SystemExit(1)

if __name__=='__main__':main()
