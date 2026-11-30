"""Reproduce a real pip lock output from two inert, offline test wheels.

This fixture helper does not install packages and is not used by the parser.
The wheel payloads contain only static metadata; no build hooks are present.
"""
import csv
import base64
import hashlib
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread
import zipfile

ROOT=Path(__file__).resolve().parent
WHEELS=ROOT/'wheels'


def main():
    WHEELS.mkdir(exist_ok=True)
    for name,version,requires in [('pylock_fixture_leaf','2.0',None),
                                  ('pylock_fixture_app','1.0','pylock-fixture-leaf==2.0')]:
        info=name+'-'+version+'.dist-info/'
        metadata='Metadata-Version: 2.1\nName: '+name.replace('_','-')+'\nVersion: '+version+'\n'
        if requires:
            metadata+='Requires-Dist: '+requires+'\n'
        entries={info+'METADATA':metadata+'\n',
                 info+'WHEEL':'Wheel-Version: 1.0\nGenerator: BOMerang inert test fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
        record=io.StringIO()
        writer=csv.writer(record,lineterminator='\n')
        for path,text in entries.items():
            payload=text.encode('utf-8')
            digest=base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b'=').decode('ascii')
            writer.writerow([path,'sha256='+digest,str(len(payload))])
        writer.writerow([info+'RECORD','',''])
        entries[info+'RECORD']=record.getvalue()
        with zipfile.ZipFile(WHEELS/(name+'-'+version+'-py3-none-any.whl'),'w') as wheel:
            for path,text in entries.items():
                wheel.writestr(zipfile.ZipInfo(path,date_time=(1980,1,1,0,0,0)),text)
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self,*args):
            pass
    with ThreadingHTTPServer(('127.0.0.1',0),partial(QuietHandler,directory=str(WHEELS))) as server:
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        command=[sys.executable,'-B','-m','pip','--isolated','--disable-pip-version-check','--no-cache-dir',
                 'lock','--no-index','--find-links','http://127.0.0.1:'+str(server.server_port)+'/',
                 '--only-binary=:all:','--output','pylock.toml','pylock-fixture-app==1.0']
        try:
            completed=subprocess.run(command,cwd=ROOT,capture_output=True,text=True,encoding='utf-8',errors='replace',
                                     env=dict(os.environ,PIP_NO_INPUT='1',PYTHONUTF8='1'),timeout=90)
        finally:
            server.shutdown()
            thread.join(timeout=5)
    if completed.returncode:
        print(completed.stdout+completed.stderr)
        raise SystemExit(completed.returncode)
    pip_version=subprocess.check_output([sys.executable,'-B','-m','pip','--version'],text=True).split()[1]
    lock=ROOT/'pylock.toml'
    provenance={'created_by':'pip','pip_version':pip_version,'network':'loopback only (127.0.0.1), --no-index; no external services',
                'installed_packages':False,'build_hooks_executed':False,
                'command':['python',*command[1:]],'lock_sha256':hashlib.sha256(lock.read_bytes()).hexdigest(),
                'wheel_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(WHEELS.iterdir())}}
    (ROOT/'provenance.json').write_text(json.dumps(provenance,indent=2)+'\n',encoding='utf-8')
    print('Generated real pip',pip_version,'pylock.toml from two offline test wheels')


if __name__=='__main__':main()
