"""Normalize raw evidence; score only an explicitly complete independent truth."""
import argparse, hashlib, json, re
from pathlib import Path
from urllib.parse import unquote, quote

def canonical(ecosystem,name,group=None):
 if ecosystem=='pypi':return re.sub(r'[-_.]+','-',name).lower()
 if ecosystem=='maven':return name if ':' in name else str(group or '')+':'+name
 return name

def normalize(raw,tool):
 rows=[]
 if tool=='bomerang':
  inputs=[('graph',r) for r in raw.get('dependencies',[])]+[('lock_observation',r) for r in raw.get('lock_packages',[])]+[('declaration',r) for r in raw.get('declaration_packages',[])]
 else:inputs=[('artifact',r) for r in raw.get('artifacts',[])]
 for layer,r in inputs:
  purl=r.get('purl','') or '';eco=r.get('ecosystem','').lower()
  match=re.match(r'pkg:([^/]+)/([^?#]+)',purl)
  if match:
   kind,path=match.groups();eco={'pypi':'pypi','maven':'maven'}.get(kind,kind)
   identity=unquote(path.split('@')[0]);name=identity.replace('/',':',1) if eco=='maven' else identity
  else:name=canonical(eco,r.get('name',''),r.get('group'))
  name=canonical(eco,name)
  v=r.get('resolved_version') if tool=='bomerang' else r.get('version')
  v=str(v) if v is not None else None
  exact=bool(v) and not any(c in v for c in '$<>=*[](),{}')
  state=r.get('version_status','unknown') if tool=='bomerang' else ('inferred' if exact else 'unresolved')
  state={'confirmed':'confirmed','inferred':'inferred','estimated':'inferred'}.get(state,'unresolved')
  if not exact:state='unresolved'
  # A scanner-reported version is evidence of that scanner's claim, never truth.
  activation=r.get('activation_status','unknown')
  if activation not in {'active','inactive','unknown'}:activation='unknown'
  rows.append({'ecosystem':eco,'original_name':r.get('name'),'normalized_name':name,'resolved_version':v,'declared_version':r.get('declared_version'),
   'version_status':state,'purl':purl,'canonical_purl':('pkg:'+eco+'/'+('/'.join(quote(x,safe='.-_~') for x in name.split(':',1)) if eco=='maven' else quote(name,safe='.-_~'))+('@'+quote(v,safe='.-_~') if exact else '')) if eco in {'maven','pypi'} else None,
   'layer':layer,'activation_status':activation,'dependency_kind':r.get('dependency_kind','unknown'),
   'depth':r.get('depth'),'scope':r.get('scope'),'scopes':r.get('scopes',[]),'optional':r.get('optional'),
   'source_files':r.get('source_files',r.get('locations',[])),'version_evidence':r.get('version_evidence'),
   'dependencies':r.get('dependencies',[]),'tool':tool,'raw_record':r})
 return rows

def keys(rows,version=False):
 return {(r['ecosystem'],r['normalized_name'],r.get('resolved_version'),r.get('version_status')) if version else (r['ecosystem'],r['normalized_name']) for r in rows}

def fraction(n,d):return n/d if d else None
def score(truth,detected):
 if not truth.get('complete') or not truth.get('independent') or not truth.get('scope_approved'):
  return {'status':'N/A','reason':'Independent complete truth and approved matching scope required'}
 expected=truth['packages']
 if any(r.get('version_status')!='confirmed' or not r.get('resolved_version') for r in expected):
  return {'status':'N/A','reason':'Primary version metric requires confirmed truth versions; retain unresolved rows'}
 t={(r['ecosystem'],r['normalized_name'],r['resolved_version']) for r in expected}
 # Unknown and inferred detections remain unmatched claims, never upgraded.
 d={(r['ecosystem'],r['normalized_name'],r.get('resolved_version') if r.get('version_status')=='confirmed' else ('unconfirmed',r.get('resolved_version'))) for r in detected}
 tp=len(t&d);fp=len(d-t);fn=len(t-d)
 p=fraction(tp,tp+fp);r=fraction(tp,tp+fn)
 matched_names={(e,n) for e,n,v in t}&{(e,n) for e,n,v in d}
 exact_names={(e,n) for e,n,v in t&d}
 return {'status':'scored','tp':tp,'fp':fp,'fn':fn,'precision':p,'recall':r,'f1':fraction(2*tp,2*tp+fp+fn),
  'omission_rate':fraction(fn,tp+fn),'truth_package_versions':len(t),'name_matched_packages':len(matched_names),
  'version_matched_names':len(exact_names),'version_match_among_name_matches':fraction(len(exact_names),len(matched_names)),
  'version_match_over_truth':fraction(tp,len(t))}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('tool',choices=['bomerang','syft']);p.add_argument('input',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
 rows=normalize(json.loads(a.input.read_text(encoding='utf-8-sig')),a.tool)
 a.output.parent.mkdir(parents=True,exist_ok=True)
 with a.output.open('x',encoding='utf-8') as f:json.dump({'raw_path':a.input.as_posix(),'raw_sha256':hashlib.sha256(a.input.read_bytes()).hexdigest(),'packages':rows},f,ensure_ascii=False,indent=2)

if __name__=='__main__':main()
