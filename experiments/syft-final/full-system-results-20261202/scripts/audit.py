from pathlib import Path
import argparse,collections,hashlib,json,math,re,shutil,xml.etree.ElementTree as ET
from html.parser import HTMLParser
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  while x:=f.read(1048576):h.update(x)
 return h.hexdigest()
def put(p,d):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--base',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();base=a.base.resolve();out=a.out.resolve();share=out/'github-share';errors=[];checks=[]
 if not out.is_relative_to(base/'analysis'):raise RuntimeError('Wrong output root')
 def check(name,ok,detail=None):
  checks.append({'check':name,'pass':bool(ok),'detail':detail})
  if not ok:errors.append(name)
 rows=read(out/'data/repository-comparison.json');cases=read(out/'data/execution-cases-121.json');ts=read(out/'data/timing-statistics.json');old=read(base/'reports/final-system-01/aggregate-timing.json')
 check('20 unique repositories',len(rows)==20 and len({r['id'] for r in rows})==20)
 check('121 distinct measured cases',len(cases)==121 and len({r['case'] for r in cases})==121)
 check('original repository classifications preserved',dict(collections.Counter(r['bomerang_state'] for r in rows))=={'success':8,'partial_success':5,'failure':7})
 for r in rows:
  p=read(out/'data/package-differences'/(r['id']+'.json'))
  if p['comparable']:
   for layer in ['graph_name','graph_name_version_frozen','observed_all_layers_name','nonempty_reported_version_text','A_confirmed_version_vs_B_reported_text']:
    z=p[layer];check(r['id']+' '+layer+' set partition',z['a']==z['intersection']+z['a_only_count'] and z['b']==z['intersection']+z['b_only_count'])
  else:check(r['id']+' failed input does not become zero',all(r[k] is None for k in ['bomerang_raw_graph_rows','common_name_count','bomerang_only_name_count','syft_only_name_count']))
 for t in ts:
  prev=next(x for x in old if x['id']==t['id'] and x['system']==t['system'])['timing'];now=t['normal_pipeline_boundary_seconds']
  ok=now['n']==prev['completed_n']
  for k in ['median','min','max','population_stddev']:
   ok=ok and ((now[k] is None and prev[k] is None) or (now[k] is not None and prev[k] is not None and math.isclose(now[k],prev[k],rel_tol=1e-10,abs_tol=1e-9)))
  check(t['id']+' '+t['system']+' timing agrees with frozen final aggregation',ok)
 m4=[r for r in cases if r['id']=='M04' and r['system']=='bomerang'];check('M04 exactly one excluded and three eligible',len(m4)==4 and sum(r['normal_timing_eligible'] for r in m4)==3 and next(r for r in m4 if r['repeat']==2)['normal_timing_eligible'] is False)
 check('API limit cases excluded from normal timing',all(not c['normal_timing_eligible'] and c['raw_package_rows'] is None for c in cases if c['status']=='upload_limit_exceeded'))
 truth=read(out/'data/independent-truth-current.json');check('full project truth remains incomplete 20/20',len(truth)==20 and not any(t['complete_project_truth'] for t in truth));check('18 repositories have independent positive evidence',sum(t['any_independent_positive_evidence'] for t in truth)==18)
 bounded=read(out/'data/bounded-scope-metrics.json')
 for b in bounded:
  if b['id']=='P02':check(b['tool']+' closed lexical scope reconciles',b['name']['truth_n']==15 and b['name_version']['truth_n']==16 and b['name']['TP']==15 and b['name_version']['TP']==16 and b['name']['FP']==b['name']['FN']==0)
  else:check(b['tool']+' Requests bounded direct-name evidence',b['known_direct_names']==4 and b['found_direct_names']==0 and b['precision'] is None and b['F1'] is None)
 refs=read(out/'data/syft-reference-review.json');check('nine repeated dangling refs separated from schema verdict',len(refs)==9 and all(r['schema_valid'] and not r['reference_integrity_valid'] and not r['reference_defined'] for r in refs))
 for ident in ['J02','M01','M02']:check(ident+' same dangling identity in three repeats',len({r['reference'] for r in refs if r['id']==ident})==1 and len([r for r in refs if r['id']==ident])==3)
 figures=list((out/'figures').glob('*.svg'));check('eight well-formed standalone SVGs',len(figures)==8)
 for p in figures:
  tree=ET.parse(p);check(p.name+' SVG viewBox and text exist',bool(tree.getroot().get('viewBox')) and bool(tree.findall('.//{http://www.w3.org/2000/svg}text')))
 # JSONL row schema and counts, without copying any raw credentials or sources.
 handoff=[]
 for name in ['packages.all-121.jsonl','package-lookups.all-121.jsonl','vulnerabilities.all-121.jsonl']:
  p=out/'private'/name;count=0;case_ids=set()
  with p.open(encoding='utf-8') as src:
   for line in src:
    x=json.loads(line);count+=1;case_ids.add(x['case'])
  handoff.append({'path':'private/'+name,'rows':count,'distinct_cases_with_rows':len(case_ids),'bytes':p.stat().st_size,'sha256':sha(p),'absence_warning':'zero rows does not imply execution success or no vulnerability'})
 put(out/'private/derived-handoff-manifest.json',handoff)
 # Conditional local raw collection manifest only, no files transferred.
 raw=[];seen=set()
 for c in cases:
  folder=base/c['case'];manifest=read(folder/'artifact-manifest.json')
  for item in manifest['artifacts']+[{'path':'artifact-manifest.json','sha256':sha(folder/'artifact-manifest.json'),'bytes':(folder/'artifact-manifest.json').stat().st_size}]:
   p=folder/item['path'];rel=p.relative_to(base).as_posix()
   if rel in seen or p.suffix.lower() not in {'.json','.jsonl','.log','.stdout','.stderr','.body','.txt'}:continue
   if any(x in p.relative_to(folder).parts for x in ['input','backend-jobs','downloads']):continue
   seen.add(rel);raw.append({'path':rel,'sha256':item['sha256'],'bytes':item['bytes'],'sharing_status':'candidate only; inspect/redact PII and absolute paths before any transfer; never publish raw automatically'})
 put(out/'private/raw-transfer-manifest.json',raw)
 # Original measurements and all input hashes were checked in analyze.py; ensure no original reference changed since.
 protected=read(out/'private/preservation-before.json')
 mismatch=[e['path'] for e in protected if sha(base/e['path'])!=e['sha256']]
 check('all 323 original reference hashes remain unchanged',not mismatch,mismatch)
 preservation=read(out/'private/preservation-check.json');check('all original artifacts and scoped file seals passed',not preservation['errors'] and preservation['artifact_files_checked']==13367 and preservation['scoped_files_checked']==75735)
 # Add portable analysis-only builders; no benchmark runner included.
 (share/'scripts').mkdir(exist_ok=True)
 for name in ['analyze.py','report.py','audit.py']:
  p=out/'scripts'/name;text=p.read_text(encoding='utf-8')
  if name=='report.py':text=text.replace("|wondo","")
  (share/'scripts'/name).write_text(text,encoding='utf-8')
 (share/'ANALYSIS-REPRODUCE.md').write_text("""# 분석만 재현

이 스크립트는 기존 결과 JSON을 읽어 집계한다. 새로운 본실험·parser·취약점 엔진 실행 명령은 없다.
기존 archive와 runs는 복구/실행하지 말고 별도 전달받은 동일 SHA 자료를 사용한다.

새 분석 경로에서만 다음을 실행한다:
    python -B scripts/analyze.py --base <EXPERIMENT_BASE> --out <NEW_DIRECTORY_UNDER_BASE_ANALYSIS>
    python -B scripts/report.py --base <EXPERIMENT_BASE> --out <SAME_NEW_DIRECTORY>
    python -B scripts/audit.py --base <EXPERIMENT_BASE> --out <SAME_NEW_DIRECTORY>

필요한 Python 패키지는 packaging, Matplotlib, numpy, Pillow다. 측정 환경에 설치하지 말고 별도 분석 환경을 사용한다. 이 패키지 생성에 사용한 버전은 data/plotting-environment.json에 있다. 사용자 외부 프로젝트 setup/build/install은 실행하지 않는다.

원본 CSV/XLSX를 수정하지 않고 Markdown/JSON/자체 HTML 표와 SVG를 생성한다. 실제 결과 파일이 없으면 실패 상태/N/A로 보존한다. 전체 정확도·CVE 정확도는 완전 독립 정답이 없으므로 N/A다. 제한 지표의 scope/evidence를 그대로 유지한다.
""",encoding='utf-8')
 # Privacy scan on actual publication candidates, including portable scripts; no original raw included.
 privacy=[];patterns={'local_home':r'(?i)[A-Z]:[\\/]+Users[\\/]+[A-Za-z0-9_. -]+[\\/]|/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/','email':r'(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}','credential':r'(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{25,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'}
 for p in share.rglob('*'):
  if not p.is_file():continue
  text=p.read_text(encoding='utf-8')
  for kind,pat in patterns.items():
   found=list(re.finditer(pat,text))
   if found:privacy.append({'path':p.relative_to(share).as_posix(),'kind':kind,'matches':len(found)})
 check('publication candidates have no detected private paths/emails/credentials',not privacy,privacy)
 # Link/HTML shape checks. Browser interactive checks saved separately.
 class Parse(HTMLParser):
  def __init__(self):super().__init__();self.images=[]
  def handle_starttag(self,tag,attrs):
   z=dict(attrs)
   if tag=='img':self.images.append(z['src'])
 parser=Parse();parser.feed((share/'dashboard.html').read_text(encoding='utf-8'));check('local dashboard has eight existing SVG image references',len(parser.images)==8 and all((share/p).is_file() for p in parser.images))
 check('share package excludes source/input/env/cache archives',not any(p.suffix.lower() in {'.zip','.gz','.jar','.class','.exe','.dll','.png'} for p in share.rglob('*') if p.is_file()))
 (out/'private/quantitative-audit.json').write_text(json.dumps({'checks':checks,'errors':errors,'privacy_findings':privacy,'original_data_preserved':not mismatch,'experiments_reexecuted':0},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 if errors:raise RuntimeError('Audit issues: '+str(errors))
 manifest=[{'path':p.relative_to(share).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p),'provenance':'existing sealed measurement analysis; see data/source-index.json'} for p in sorted(share.rglob('*')) if p.is_file() and p.name!='SHARE-MANIFEST.json']
 put(share/'SHARE-MANIFEST.json',manifest)
 put(out/'data/share-summary.json',{'candidate_files':len(manifest)+1,'total_bytes_including_manifest':sum(p.stat().st_size for p in share.rglob('*') if p.is_file()),'privacy_findings':0,'source_archives_included':False,'actual_external_uploads':0,'git_commit_push_merge':False})
 summary={'checks_passed':len(checks),'check_failures':0,'preserved_measured_cases':121,'artifact_files_verified':preservation['artifact_files_checked'],'scoped_input_files_verified':preservation['scoped_files_checked'],'figures':8,'public_share_files':len(manifest)+1,'public_share_bytes':sum(p.stat().st_size for p in share.rglob('*') if p.is_file()),'raw_collection_candidates':len(raw),'raw_collection_candidate_bytes':sum(r['bytes'] for r in raw),'new_measurements':0,'original_changes':0}
 put(out/'data/final-audit-summary.json',summary)
 print(json.dumps(summary),flush=True)
if __name__=='__main__':main()
