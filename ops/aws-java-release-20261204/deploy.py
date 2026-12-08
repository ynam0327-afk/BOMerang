"""Guarded on-server release; --check prepares only, --apply changes the service.
Run as the existing Ubuntu app owner; sudo is used only for service/Nginx config.
"""
import argparse,datetime,json,os,pathlib,re,shlex,shutil,subprocess,time,urllib.request
from prepare_release import prepare,PROFILES,sha
from postcheck import check
SERVICE='bomerang.service'
def privileged(*cmd,check=True):return subprocess.run(([] if os.geteuid()==0 else ['sudo','-n'])+list(cmd),check=check,capture_output=True,text=True)
def body_config(text,profile):
 matches=list(re.finditer(r'(?m)^([ \t]*)client_max_body_size\s+[^;]+;',text))
 if len(matches)!=1:raise ValueError('Expected exactly one explicit client_max_body_size in the selected active Nginx file')
 size='31m' if profile=='java-review' else '321m'
 return re.sub(r'(?m)^([ \t]*)client_max_body_size\s+[^;]+;',lambda m:m[1]+'client_max_body_size '+size+';',text)
def effective_limits():
 pid=subprocess.check_output(['systemctl','show',SERVICE,'--property=MainPID','--value'],text=True).strip()
 if not pid.isdecimal() or int(pid)==0:raise RuntimeError('Service PID unavailable')
 proc=pathlib.Path('/proc')/pid/'environ'
 try:raw=proc.read_bytes()
 except PermissionError:raw=privileged('cat',str(proc)).stdout.encode()
 keys=PROFILES['java-review'];result={}
 for entry in raw.split(b'\0'):
  key,sep,value=entry.partition(b'=')
  if sep and key.decode(errors='ignore') in keys:result[key.decode()]=int(value)
 return result

def main():
 p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');p.add_argument('--check',action='store_true');p.add_argument('--app',type=pathlib.Path,default=pathlib.Path('/home/ubuntu/bomerang'));p.add_argument('--profile',choices=PROFILES,default='java-review');p.add_argument('--nginx-conf',type=pathlib.Path,default=pathlib.Path('/etc/nginx/sites-enabled/bomerang'));p.add_argument('--javac',default='javac');a=p.parse_args()
 if a.apply and a.check:p.error('Choose --check or --apply')
 app=a.app.resolve();stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f');stage=app.parent/('bomerang-java-stage-'+stamp)
 plan=prepare(app,stage,a.profile,a.javac);nginx=a.nginx_conf.resolve();original_nginx=nginx.read_text();new_nginx=body_config(original_nginx,a.profile);(stage/'nginx.conf').write_text(new_nginx)
 mem={line.split(':',1)[0]:int(line.split()[1])*1024 for line in pathlib.Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:')};available=mem['MemAvailable'];disk=shutil.disk_usage(app.parent).free
 if disk<2*1024**3:raise RuntimeError('At least 2 GiB free disk required for staged release and input/output')
 if a.profile=='full-benchmark' and available<4*1024**3:raise RuntimeError('full-benchmark requires >=4 GiB MemAvailable; production limits were NOT changed')
 subprocess.run(['systemctl','is-active','--quiet',SERVICE],check=True)
 summary={'profile':a.profile,'limits':PROFILES[a.profile],'nginx_body_limit':'31m' if a.profile=='java-review' else '321m','stage':str(stage),'available_memory_bytes':available,'free_disk_bytes':disk,'production_changed':False}
 (stage/'preflight.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2),flush=True)
 if not a.apply:print('Prepared only. Review stage/plan.json and rerun with --apply to release.');return
 privileged('true')
 backup=app.parent/('bomerang-java-backup-'+stamp);backup.mkdir(mode=0o700);core=app/'core';backend=app/'backend/app.py';classes=core/'build/classes';dropin=pathlib.Path('/etc/systemd/system')/(SERVICE+'.d')/'60-java-parser-limits.conf';had_dropin=dropin.exists();had_classes=classes.exists()
 for rel,before in plan['source_before'].items():
  target=core/rel;current=sha(target.read_bytes()) if target.exists() else None
  if current!=before:raise RuntimeError('Source changed after preflight: '+rel)
 if sha(backend.read_bytes())!=plan['backend_before'] or nginx.read_text()!=original_nginx:raise RuntimeError('Backend/Nginx changed after preflight')
 for rel in plan['runtime_files']:
  source=core/rel
  if source.exists():target=backup/'core'/rel;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,target)
 shutil.copy2(backend,backup/'app.py');shutil.copy2(nginx,backup/'nginx.conf')
 if had_classes:shutil.copytree(classes,backup/'classes')
 if had_dropin:privileged('cp','-a',str(dropin),str(backup/'dropin.conf'))
 (backup/'plan.json').write_text(json.dumps(plan,indent=2))
 settings='[Service]\n'+''.join('Environment="'+k+'='+str(v)+'"\n' for k,v in PROFILES[a.profile].items());(stage/'limits.conf').write_text(settings)
 try:
  privileged('systemctl','stop',SERVICE)
  for rel in plan['runtime_files']:
   target=core/rel;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(stage/'core'/rel,target)
  if classes.exists():shutil.rmtree(classes)
  shutil.copytree(stage/'classes',classes);shutil.copy2(stage/'backend/app.py',backend)
  privileged('install','-d',str(dropin.parent));privileged('install','-m','644',str(stage/'limits.conf'),str(dropin));privileged('install','-m','644',str(stage/'nginx.conf'),str(nginx));privileged('nginx','-t');privileged('systemctl','daemon-reload');privileged('systemctl','start',SERVICE);privileged('systemctl','reload','nginx')
  last=None
  for attempt in range(10):
   try:
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));response=opener.open('http://127.0.0.1:8000/api/health',timeout=3);response.close();break
   except Exception as e:last=e;time.sleep(1)
  else:raise RuntimeError('Java API postcheck failed: '+str(last))
  result=check('http://127.0.0.1:8000')
  effective=effective_limits()
  if effective!=PROFILES[a.profile]:raise RuntimeError('Running service limits differ from selected profile')
  result.update(production_changed=True,profile=a.profile,effective_limits=effective,backup=str(backup),full_20_rerun=False,CVE_accuracy=None);(stage/'DEPLOYED.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
 except Exception:
  privileged('systemctl','stop',SERVICE,check=False)
  for rel,before in plan['source_before'].items():
   target=core/rel
   if before is None:target.unlink(missing_ok=True)
   else:shutil.copy2(backup/'core'/rel,target)
  if classes.exists():shutil.rmtree(classes)
  if had_classes:shutil.copytree(backup/'classes',classes)
  shutil.copy2(backup/'app.py',backend);privileged('install','-m','644',str(backup/'nginx.conf'),str(nginx))
  if had_dropin:privileged('cp','-a',str(backup/'dropin.conf'),str(dropin))
  else:privileged('rm','-f',str(dropin))
  privileged('systemctl','daemon-reload',check=False);privileged('systemctl','start',SERVICE,check=False);privileged('nginx','-t',check=False);privileged('systemctl','reload','nginx',check=False)
  print('Release failed; restored previous files/config. Backup:',backup,flush=True);raise
if __name__=='__main__':main()
