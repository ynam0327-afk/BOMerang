"""Draft urllib PyPI response recorder/replayer around the existing local CLI.

Usage: python trace_http.py record NEW_STORE INPUT_DIR [integrated_parser options]
       python trace_http.py replay STORE INPUT_DIR [same options]
Only the repository's integrated_parser.py is executed. No upstream scripts.
"""
import collections, datetime, hashlib, io, json, runpy, sys, urllib.error, urllib.request
from pathlib import Path
from prepare import ROOT

def main():
 if len(sys.argv)<4 or sys.argv[1] not in {'record','replay'}:raise SystemExit(__doc__)
 mode,store=sys.argv[1],Path(sys.argv[2]);args=sys.argv[3:]
 if mode=='record':store.mkdir(parents=True,exist_ok=False)
 original=urllib.request.urlopen;counts=collections.Counter()
 class Response(io.BytesIO):
  def __init__(self,data,meta):super().__init__(data);self.status=meta['status'];self.code=self.status;self.headers=meta['headers'];self.url=meta['url']
  def geturl(self):return self.url
  def info(self):return self.headers
 def traced(request,*a,**kw):
  url=request.full_url if hasattr(request,'full_url') else str(request)
  if not url.startswith('https://pypi.org/pypi/'):raise RuntimeError('Unrecorded URL outside PyPI metadata policy')
  counts[url]+=1;key=hashlib.sha256(url.encode()).hexdigest()+'-'+str(counts[url]);path=store/(key+'.json');body=store/(key+'.body')
  if mode=='replay':
   meta=json.loads(path.read_text(encoding='utf-8'));data=body.read_bytes()
   if hashlib.sha256(data).hexdigest()!=meta['sha256']:raise ValueError('HTTP evidence hash mismatch')
   if meta['status']>=400:raise urllib.error.HTTPError(url,meta['status'],meta['reason'],meta['headers'],io.BytesIO(data))
   return Response(data,meta)
  error=None
  try:response=original(request,*a,**kw)
  except urllib.error.HTTPError as e:response=e;error=e
  with response:data=response.read();meta={'url':url,'status':response.code,'headers':dict(response.headers),'reason':str(getattr(response,'reason','')),'captured_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'sha256':hashlib.sha256(data).hexdigest()}
  with body.open('xb') as f:f.write(data)
  with path.open('x',encoding='utf-8') as f:json.dump(meta,f,ensure_ascii=False,indent=2)
  if error:raise urllib.error.HTTPError(url,meta['status'],meta['reason'],meta['headers'],io.BytesIO(data))
  return Response(data,meta)
 urllib.request.urlopen=traced
 sys.path[:0]=[str(ROOT),str(ROOT/'python-security-integration')]
 sys.argv=[str(ROOT/'integrated_parser.py'),*args]
 runpy.run_path(str(ROOT/'integrated_parser.py'),run_name='__main__')

if __name__=='__main__':main()
