"""Prepare and validate an AWS Java release without changing deployed files."""
import argparse,ast,hashlib,json,pathlib,shutil,subprocess,tempfile,os
BASE=pathlib.Path(__file__).resolve().parent
PROFILES={
 'java-review':{'BOMERANG_MAX_UPLOAD_BYTES':30*1024**2,'BOMERANG_MAX_UNPACKED_BYTES':150*1024**2,'BOMERANG_MAX_ZIP_FILES':5000},
 'full-benchmark':{'BOMERANG_MAX_UPLOAD_BYTES':320*1024**2,'BOMERANG_MAX_UNPACKED_BYTES':512*1024**2,'BOMERANG_MAX_ZIP_FILES':25000},
}
OLD="cp=java_compile() if any(p.name in ('pom.xml','build.gradle','build.gradle.kts') for p in project.rglob('*') if p.is_file()) else CORE/'build'/'classes'"
NEW="cp=java_compile() if any((p.name == 'pom.xml' or (p.name.endswith(('.gradle', '.gradle.kts')) and p.name not in ('settings.gradle', 'settings.gradle.kts'))) for p in project.rglob('*') if p.is_file()) else CORE/'build'/'classes'"
def sha(b):return hashlib.sha256(b.replace(b'\r\n',b'\n')).hexdigest()
def overlay_backend(text):
 ast.parse(text)
 if text.count(NEW)==1:return text
 if text.count(OLD)!=1:raise ValueError('Backend compile detection differs from reviewed source; no replacement performed')
 result=text.replace(OLD,NEW);ast.parse(result);return result

def prepare(app,stage,profile,javac='javac'):
 app=pathlib.Path(app).resolve();stage=pathlib.Path(stage).resolve();core=app/'core'
 if stage.exists() and any(stage.iterdir()):raise ValueError('Stage must be new/empty')
 manifest=json.loads((BASE/'source-manifest.json').read_text());runtime={k:v for k,v in manifest['files'].items() if not k.startswith('test_')}
 for rel,entry in runtime.items():
  p=core/rel
  if not p.resolve().is_relative_to(core) or p.is_symlink():raise ValueError('Unsafe source path: '+rel)
  current=sha(p.read_bytes()) if p.exists() else None
  if current not in [entry['before_normalized_sha256'],entry['after_normalized_sha256']]:raise ValueError('Source differs from reviewed base: '+rel)
 backend=app/'backend/app.py';raw=backend.read_bytes();new=overlay_backend(raw.decode('utf-8'))
 # Require the recent configurable-limit backend; do not overwrite earlier/custom versions.
 for key in ['BOMERANG_MAX_UPLOAD_BYTES','BOMERANG_MAX_UNPACKED_BYTES','BOMERANG_MAX_ZIP_FILES']:
  if key not in new:raise ValueError('Configurable limit missing: '+key)
 stage.mkdir(parents=True,exist_ok=True);(stage/'core').mkdir();shutil.copytree(core/'src',stage/'core/src')
 payload=BASE/'files' if (BASE/'files').is_dir() else BASE.parents[1]
 for rel in runtime:
  p=stage/'core'/rel;p.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(payload/rel,p)
 (stage/'backend').mkdir();(stage/'backend/app.py').write_text(new,encoding='utf-8')
 subprocess.run(['python3',str(BASE/'build_java.py'),str(stage/'core'),'--javac',javac,'--out',str(stage/'classes')],check=True)
 for p in (stage/'classes').rglob('*.class'):
  if int.from_bytes(p.read_bytes()[6:8],'big')!=61:raise ValueError('Non-Java17 class: '+str(p))
 plan={'profile':profile,'limits':PROFILES[profile],'runtime_files':list(runtime),'source_before':{rel:sha((core/rel).read_bytes()) if (core/rel).exists() else None for rel in runtime},'backend_before':sha(raw),'backend_after':sha(new.encode()),'stage':str(stage),'service':'bomerang.service','changed_in_production':False}
 (stage/'plan.json').write_text(json.dumps(plan,indent=2));return plan
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--app',type=pathlib.Path,default=pathlib.Path('/home/ubuntu/bomerang'));a.add_argument('--stage',type=pathlib.Path,required=True);a.add_argument('--profile',choices=PROFILES,default='java-review');a.add_argument('--javac',default='javac');args=a.parse_args();print(json.dumps(prepare(args.app,args.stage,args.profile,args.javac),indent=2))
