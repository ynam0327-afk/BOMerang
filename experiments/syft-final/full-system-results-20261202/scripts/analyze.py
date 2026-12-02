from pathlib import Path
import argparse,ast,collections,datetime,hashlib,json,math,re,statistics,tomllib
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
TZ=datetime.timezone(datetime.timedelta(hours=9))
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  while x:=f.read(1048576):h.update(x)
 return h.hexdigest()
def put(p,x):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def stats(xs):
 return {'n':len(xs),'median':statistics.median(xs) if xs else None,'min':min(xs) if xs else None,'max':max(xs) if xs else None,'population_stddev':statistics.pstdev(xs) if xs else None,'sample_stddev':statistics.stdev(xs) if len(xs)>1 else None}
def relsource(s):
 if isinstance(s,dict):s=s.get('path') or s.get('accessPath') or ''
 s=re.sub('/+','/',str(s).replace('\\','/'))
 if 'bomerang_upload_' in s:s=s.split('bomerang_upload_',1)[1].partition('/')[2]
 elif '/inputs/scoped/' in s:s=s.split('/inputs/scoped/',1)[1].partition('/')[2]
 if re.match(r'^[A-Za-z]:',s):return '<local-source>/'+s.rsplit('/',1)[-1]
 return s.lstrip('/')
def key(r,v=False):return (r.get('ecosystem',''),r.get('normalized_name',''),r.get('resolved_version')) if v else (r.get('ecosystem',''),r.get('normalized_name',''))
def common(r):return r.get('ecosystem') in {'pypi','maven'}
def setinfo(a,b,v=False):
 x={key(r,v) for r in a};y={key(r,v) for r in b}
 return {'a':len(x),'b':len(y),'intersection':len(x&y),'a_only_count':len(x-y),'b_only_count':len(y-x),'a_only':sorted(x-y,key=str),'b_only':sorted(y-x,key=str),'common':sorted(x&y,key=str),'jaccard':len(x&y)/len(x|y) if x|y else None,'not_accuracy':True}
def metrics(truth,pred):
 tp=len(truth&pred);fp=len(pred-truth);fn=len(truth-pred);p=tp/(tp+fp) if tp+fp else None;r=tp/(tp+fn) if tp+fn else None
 return {'truth_n':len(truth),'prediction_n':len(pred),'TP':tp,'FP':fp,'FN':fn,'precision':p,'recall':r,'F1':2*p*r/(p+r) if p is not None and r is not None and p+r else (0.0 if p is not None and r is not None else None),'omission_rate':fn/(tp+fn) if tp+fn else None,'missing':sorted(truth-pred,key=str),'extra':sorted(pred-truth,key=str)}
def grade(items):
 c=collections.Counter(r['completion_class'] for r in items)
 return 'success' if c=={'success':3} else 'failure' if c=={'failure':3} else 'partial_success'
def slim(r):
 return {k:r.get(k) for k in ['ecosystem','original_name','normalized_name','resolved_version','declared_version','version_status','purl','canonical_purl','layer','activation_status','dependency_kind','depth','scope']}|{'source_files':[relsource(s) for s in r.get('source_files',[])]}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--base',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);args=ap.parse_args();base=args.base.resolve();out=args.out.resolve()
 if not out.is_relative_to(base/'analysis'):raise RuntimeError('Output must remain inside the new analysis directory')
 for name in ['data','private','figures','github-share/data','github-share/figures']: (out/name).mkdir(parents=True,exist_ok=True)
 repos=read(base/'inputs/frozen/repositories.json');old=base/'reports/final-system-01';records=read(old/'execution-records.private.json')
 m04=read(base/'reports/M04-normal-timing-result.private.json')
 for p in m04['additional_normal_sample_paths']:
  folder=base/p;o=read(folder/'outcome.json');records.append({'id':'M04','repeat':'extra-01','system':'bomerang','status':o['status'],'completion_class':'success','result_path':folder.relative_to(base).as_posix(),'outcome':o,'additional':True})
 assert len(records)==121
 protected=[]
 # Immutable original manifests plus every analysis input JSON and original checkpoint are sealed.
 paths={base/r['result_path']/'artifact-manifest.json' for r in records}
 paths|={base/r['result_path']/'outcome.json' for r in records}
 paths|=set((base/'inputs/frozen').rglob('*'))
 paths|=set((base/'inputs/seals').glob('*.json'))
 paths|=set(old.glob('*.json'))
 paths|={base/'CHECKPOINT.json',base/'CHECKPOINT.md',base/'reports/final-validation-02/validation.private.json'}
 for p in sorted(paths):
  if p.is_file():protected.append({'path':p.relative_to(base).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size})
 put(out/'private/preservation-before.json',protected)
 selected={};loaded_selected={};rows=[];cases=[];causes=[];timings=[];truthrows=[];lookups=[];stages=[];bounded=[];layercounts=[];rawrefs=[]
 plans={r['id']:r for r in read(base/'inputs/frozen/ground-truth-plan.json')};readiness={r['id']:r for r in read(base/'reports/input-readiness.private.json')}
 vf=read(base/'reports/final-validation-02/validation.private.json');vchecks={r['path']:r for r in vf['syft_schema_checks']}
 pkgfile=(out/'private/packages.all-121.jsonl').open('w',encoding='utf-8');vulnfile=(out/'private/vulnerabilities.all-121.jsonl').open('w',encoding='utf-8');lookupfile=(out/'private/package-lookups.all-121.jsonl').open('w',encoding='utf-8')
 for repo in repos:
  ident=repo['id'];rr=[r for r in records if r['id']==ident];aa=[r for r in rr if r['system']=='bomerang' and not r.get('additional')];bb=[r for r in rr if r['system']=='syft-grype']
  first=next((r for r in aa if (base/r['result_path']/'packages.normalized.json').exists()),None);n=first['repeat'] if first else 1
  matching_b=next(r for r in bb if r['repeat']==n);selected[ident]={'a':first['result_path'] if first else None,'b':matching_b['result_path'],'repeat':n,'rule':'first available BOMerang normalized output and same B repeat; if A absent use B rep-01 without a pair'}
  repdata={};flags={k:[] for k in ['api_input_limit','java_parser','python_parser','lock_conflict','unresolved_version','external_metadata','osv_failure','nvd_timeout','backend_integration','other']}
  if any(r['status']=='upload_limit_exceeded' for r in aa):
   for r in aa:
    flags['api_input_limit'].append({'case':r['result_path'],'HTTP':r['outcome'].get('http_status'),'response':r['outcome'].get('failure_response')})
  if ident=='P03':flags['python_parser'].append({'evidence':'inputs/scoped/P03/setup.py:61-66,98; graph/declaration empty in all repeats','interpretation':'setup.py install_requires literal list exists but integrated discovery output absent; no external execution performed'})
  if ident=='J04':flags['java_parser'].append({'evidence':'inputs/scoped/J04/retrofit/build.gradle:35-47; libs.* aliases and gradle/libs.versions.toml exist; all A graphs empty','interpretation':'observed Gradle version-catalog coverage gap; exact binary internal root cause not established'})
  if ident=='P05':flags['lock_conflict'].append({'evidence':'all repeats consistency.declaration_errors multiple_lock_files','interpretation':'explicit selection required; not automatically a parser defect; lock observations retained'})
  if ident in {'M03','M04','M05'}:flags['other'].append({'evidence':'dependency_conflicts in observed graph records','interpretation':'multiple pins/incompatible direct pins across retained modules; module environment policy unresolved'})
  network=[];summary_counts={}
  for rec in rr:
   folder=base/rec['result_path'];o=rec['outcome'];rows_p=read(folder/'packages.normalized.json')['packages'] if (folder/'packages.normalized.json').exists() else None
   nrow={'id':ident,'repeat':rec['repeat'],'system':rec['system'],'case':rec['result_path'],'status':rec['status'],'analysis_class':rec['completion_class'],'http_status':o.get('http_status'),'additional':bool(rec.get('additional')),'raw_package_rows':o.get('packages'),'raw_vulnerability_rows':o.get('findings'),'api_seconds':o.get('api_request_seconds'),'worker_seconds':o.get('total_seconds'),'stage_seconds':o.get('stages',{}),'security_diagnostics':o.get('security_diagnostics'),'normal_timing_eligible':o['status']=='completed' and not (ident=='M04' and rec['system']=='bomerang' and rec['repeat']==2),'timing_exclusion_reason':'connected standby overlap; original retained' if ident=='M04' and rec['system']=='bomerang' and rec['repeat']==2 else None,'input_preparation_mode':o.get('input_preparation_mode','fresh_zip_extract_per_repeat_v1' if rec['system']=='syft-grype' else 'original_API_unpack'),'version_confidence_counts':{},'common_package_name_count':None}
   if rows_p is not None:
    graph=[r for r in rows_p if r.get('layer')=='graph'] if rec['system']=='bomerang' else rows_p
    nrow['version_confidence_counts']=dict(collections.Counter(r.get('version_status','unresolved') for r in graph))
    nrow['common_package_name_count']=len({key(r) for r in graph if common(r)})
    nrow['all_observed_common_names']=len({key(r) for r in rows_p if common(r)})
    nrow['layers']=dict(collections.Counter(r['layer'] for r in rows_p))
    for index,r in enumerate(rows_p):
     pkgfile.write(json.dumps({'id':ident,'repeat':rec['repeat'],'system':rec['system'],'case':rec['result_path'],'record_index':index,**slim(r)},ensure_ascii=False)+'\n')
    if rec['system']=='bomerang':
     unresolved=sum(r.get('version_status')=='unresolved' for r in graph)
     if unresolved:flags['unresolved_version'].append({'case':rec['result_path'],'graph_records':unresolved,'policy':'resolve_maven=false; source uncertainty retained, not automatically parser failure'})
     errs=sum(bool(r.get('raw_record',{}).get('metadata_errors')) for r in graph)
     if errs:flags['external_metadata'].append({'case':rec['result_path'],'graph_metadata_error_records':errs})
    if rec['repeat']==n:repdata[rec['system']]=rows_p
   if rec['system']=='bomerang':
    if o.get('consistency',{}).get('declaration_errors') and ident!='P05':flags['other'].append({'case':rec['result_path'],'declaration_errors_recorded':True})
    diag=o.get('security_diagnostics',{})
    if diag.get('osv_failed',0):flags['osv_failure'].append({'case':rec['result_path'],'failed_packages':diag['osv_failed']})
    if o.get('http_status')==502:flags['backend_integration'].append({'case':rec['result_path'],'evidence':'HTTP502 and source subprocess timeout at 600 seconds','type':'backend time budget / external lookup interaction, not import/module failure'})
    errbyhost=collections.Counter();nvd_errors=[]
    for p in (folder/'http-responses').glob('*.json'):
     h=read(p);host=h.get('host');bad=h.get('error_type') or (isinstance(h.get('status'),int) and h['status']>=400)
     if bad:
      row={'case':rec['result_path'],'metadata':p.relative_to(base).as_posix(),'host':host,'http_status':h.get('status'),'error_type':h.get('error_type'),'seconds':h.get('seconds'),'request_utc':h.get('request_utc')};network.append(row);errbyhost[host]+=1
      if host=='services.nvd.nist.gov' and h.get('error_type')=='TimeoutError':nvd_errors.append(row)
      if host=='pypi.org':flags['external_metadata'].append(row)
    if nvd_errors:flags['nvd_timeout']+=nvd_errors
    scan=read(folder/'analysis/scan.json') if (folder/'analysis/scan.json').exists() else None
    if scan:
     for idx,r in enumerate(scan['results']):
      p=r['package'];lookup={'id':ident,'repeat':rec['repeat'],'case':rec['result_path'],'record_index':idx,'ecosystem':p.get('ecosystem'),'name':p.get('name'),'group':p.get('group'),'version':r.get('resolved_version'),'purl':p.get('purl'),'version_status':r.get('version_status'),'activation_status':p.get('activation_status','unknown'),'lookup_status':r.get('lookup_status'),'reason':r.get('reason'),'queried_at':r.get('queried_at'),'security_assessment_status':r.get('security_assessment_status'),'nvd_enrichment':r.get('nvd_enrichment'),'provisional':r.get('provisional')}
      # NVD details may include nested package path; retain scalar status/diagnostic fields only.
      if isinstance(lookup['nvd_enrichment'],dict):lookup['nvd_enrichment']={k:v for k,v in lookup['nvd_enrichment'].items() if k in ['status','requested','attempted','found','failed','not_found','reason','error','errors','cve_ids','queried_at']}
      lookupfile.write(json.dumps(lookup,ensure_ascii=False)+'\n')
    priority=read(folder/'analysis/priority.json') if (folder/'analysis/priority.json').exists() else None
    vr=[]
    if priority:
     for r in priority.get('results',[]):
      p=r['package']
      for v in r.get('vulnerabilities',[]):
       vr.append({'id':ident,'repeat':rec['repeat'],'system':'bomerang','case':rec['result_path'],'ecosystem':p.get('ecosystem'),'name':(str(p.get('group'))+':'+str(p.get('name'))) if p.get('group') else canonicalize_name(p.get('name','')),'version':p.get('resolved_version'),'purl':p.get('purl'),'version_status':r.get('version_status'),'activation_status':p.get('activation_status','unknown'),'vulnerability_id':v.get('canonical_id'),'aliases':v.get('all_ids',[]),'cve_ids':v.get('cve_ids',[]),'queried_at':r.get('queried_at'),'lookup_status':r.get('lookup_status'),'affected_evidence':v.get('local_version_validation'),'priority':v.get('project_priority'),'provisional':r.get('security_assessment_status')})
   else:
    grype=read(folder/'grype.json');vr=[]
    for m in grype.get('matches',[]):
     a=m['artifact'];v=m['vulnerability'];pu=a.get('purl','');eco=pu[4:].split('/',1)[0] if pu.startswith('pkg:') else a.get('type','unknown')
     vr.append({'id':ident,'repeat':rec['repeat'],'system':'grype','case':rec['result_path'],'ecosystem':eco,'name':a.get('name'),'version':a.get('version'),'purl':pu,'version_status':'inferred','activation_status':'unknown','vulnerability_id':v['id'],'aliases':sorted({v['id']}|{r['id'] for r in m.get('relatedVulnerabilities',[]) if r.get('id')}),'severity':v.get('severity'),'affected_evidence':m.get('matchDetails',[]),'db':o.get('database'),'query_status':'CLI completed; no per-package negative evidence implied by absence of a match'})
   for r in vr:vulnfile.write(json.dumps(r,ensure_ascii=False)+'\n')
   nrow['common_vulnerability_match_rows']=sum(r['ecosystem'] in {'maven','pypi'} for r in vr)
   nrow['common_unique_package_vulnerability_ids']=len({(r['ecosystem'],r['purl'],r['version'],r['vulnerability_id']) for r in vr if r['ecosystem'] in {'maven','pypi'}})
   cases.append(nrow)
   if rec['repeat']==n:summary_counts[rec['system']]=nrow
  a=repdata.get('bomerang');b=repdata['syft-grype'];ag=[r for r in a or [] if r['layer']=='graph' and common(r)];bg=[r for r in b if common(r)]
  comp={'id':ident,'representative_pair':selected[ident],'comparable':a is not None,'graph_name':setinfo(ag,bg) if a is not None else None,'graph_name_version_frozen':setinfo(ag,bg,True) if a is not None else None,'observed_all_layers_name':setinfo([r for r in a if common(r)],bg) if a is not None else None}
  if a is not None:
   comp['nonempty_reported_version_text']=setinfo([r for r in ag if r.get('resolved_version') not in [None,'']],[r for r in bg if r.get('resolved_version') not in [None,'']],True)
   comp['A_confirmed_version_vs_B_reported_text']=setinfo([r for r in ag if r.get('version_status')=='confirmed' and r.get('resolved_version')],[r for r in bg if r.get('resolved_version')],True)
   comp['bare_name_intersection']=len({r['normalized_name'] for r in ag}&{r['normalized_name'] for r in bg})
  put(out/'data/package-differences'/(ident+'.json'),comp)
  loaded_selected[ident]={'a':a,'b':b}
  timing={}
  for system in ['bomerang','syft-grype']:
   items=[r for r in cases if r['id']==ident and r['system']==system];normal=[r for r in items if r['normal_timing_eligible']];values=[r['api_seconds'] if system=='bomerang' else sum(r['stage_seconds'].get(k,0) for k in ['input_preparation','syft_analysis_and_sbom','grype_vulnerability']) for r in normal]
   st={k:stats([r['stage_seconds'][k] for r in normal if k in r['stage_seconds']]) for k in sorted({k for r in normal for k in r['stage_seconds']})}
   proxy=[sum(r['stage_seconds'].get(k,0) for k in ['dependency','sbom']) if system=='bomerang' else r['stage_seconds'].get('syft_analysis_and_sbom',0) for r in normal]
   shares=[r['stage_seconds']['vulnerability_queries']/r['api_seconds'] for r in normal if system=='bomerang' and r['api_seconds'] and 'vulnerability_queries' in r['stage_seconds']]
   timing[system]={'normal_pipeline_boundary_seconds':stats(values),'normal_worker_wall_seconds':stats([r['worker_seconds'] for r in normal]),'all_attempt_n':len(items),'main_attempt_n':sum(not r['additional'] for r in items),'additional_n':sum(r['additional'] for r in items),'normal_n':len(normal),'source_partial_n':sum(r['status']=='partial_service_failure' for r in items),'failed_n':sum(r['status'] not in {'completed','partial_service_failure'} for r in items),'analysis_partial_n':sum(r['analysis_class']=='partial_success' for r in items),'standby_excluded_n':sum(r['timing_exclusion_reason'] is not None for r in items),'stages':st,'dependency_plus_SBOM_candidate_seconds':stats(proxy),'strictly_comparable_stage_claim':False,'lookup_share_of_API':stats(shares),'input_preparation_modes':dict(collections.Counter(r['input_preparation_mode'] for r in normal)),'case_paths':[r['case'] for r in normal]}
   timings.append({'id':ident,'system':system,**timing[system]})
  truth=read(base/'inputs/frozen/ground-truth'/(ident+'.json'));positives={(r['ecosystem'],r['normalized_name']) for r in truth['packages'] if r.get('ecosystem') in {'maven','pypi'}}
  tr={'id':ident,'complete_project_truth':truth['complete'],'independent':truth['independent'],'scope_approved':truth.get('scope_approved'),'declaration_rows':len(truth['packages']),'known_positive_names':len(positives),'literal_pin_rows':sum(r.get('version_status')=='confirmed' for r in truth['packages']),'lock_candidates':plans[ident]['lock_files'],'tools':plans[ident]['tools'],'technical_constraints':plans[ident]['technical_constraints'],'environment':plans[ident]['required_environment'],'coverage_statement':truth['coverage'],'global_precision':None,'global_recall':None,'global_F1':None,'global_omission_rate':None,'needed_truth':['per-module/group/profile/environment resolved dependency closure','independent exact versions and activation selection','direct/transitive edges','source-complete declaration/lock validation'],'cannot_evaluate_api_pipeline':first is None}
  for system,rp in [('bomerang',ag if a is not None else None),('syft',bg)]:
   hit=positives&{key(r) for r in rp} if rp is not None else None
   tr[system+'_known_positive_coverage']={'hits':len(hit),'denominator':len(positives),'coverage':len(hit)/len(positives) if positives else None} if hit is not None else None
  truthrows.append(tr)
  cr={'id':ident,'state':grade(aa),'assessed_parser_outputs':first is not None,'causes':{k:v for k,v in flags.items() if v},'absent_evidence_is_not_proof_of_no_problem':True,'external_failures':network,'input_limits':readiness[ident]}
  causes.append(cr)
  ca=summary_counts.get('bomerang');cb=summary_counts['syft-grype']
  row={'id':ident,'repository':repo['repository'],'type':'Python' if ident.startswith('P') else 'Java' if ident.startswith('J') else 'Java+Python','commit':repo['commit'],'bomerang_state':grade(aa),'syft_grype_process_state':grade(bb),'syft_reference_warning':ident in {'J02','M01','M02'},'selected_repeat':n,'pair_status':first['status'] if first else 'N/A: API pipeline unavailable','bomerang_raw_graph_rows':ca['raw_package_rows'] if ca else None,'syft_raw_artifact_rows_all_ecosystems':cb['raw_package_rows'],'bomerang_common_name_count':comp['graph_name']['a'] if comp['graph_name'] else None,'syft_common_name_count':len({key(r) for r in bg}),'common_name_count':comp['graph_name']['intersection'] if comp['graph_name'] else None,'bomerang_only_name_count':comp['graph_name']['a_only_count'] if comp['graph_name'] else None,'syft_only_name_count':comp['graph_name']['b_only_count'] if comp['graph_name'] else None,'name_version_key_matches_with_null':comp['graph_name_version_frozen']['intersection'] if a is not None else None,'nonempty_version_text_matches':comp['nonempty_reported_version_text']['intersection'] if a is not None else None,'A_confirmed_version_text_matches':comp['A_confirmed_version_vs_B_reported_text']['intersection'] if a is not None else None,'bomerang_observed_all_layers_names':comp['observed_all_layers_name']['a'] if a is not None else None,'A_lock_observation_rows':sum(r['layer']=='lock_observation' for r in a or []) if a is not None else None,'bomerang_findings_selected_raw':ca['raw_vulnerability_rows'] if ca else None,'grype_matches_selected_all_ecosystems':cb['raw_vulnerability_rows'],'bomerang_vulnerability_rows_range':[min(x['outcome']['findings'] for x in aa if x['outcome'].get('findings') is not None),max(x['outcome']['findings'] for x in aa if x['outcome'].get('findings') is not None)] if any(x['outcome'].get('findings') is not None for x in aa) else None,'A_common_vulnerability_matches':ca['common_vulnerability_match_rows'] if ca else None,'B_common_vulnerability_matches':cb['common_vulnerability_match_rows'],'A_normal_API_median':timing['bomerang']['normal_pipeline_boundary_seconds']['median'],'B_normal_CLI_pipeline_median':timing['syft-grype']['normal_pipeline_boundary_seconds']['median'],'cause_tags':list(cr['causes'])}
  rows.append(row)
  put(out/'ANALYSIS-CHECKPOINT.json',{'phase':'analysis','completed_repository_ids':[r['id'] for r in rows],'experiments_reexecuted':False})
  print(json.dumps({'analyzed':ident,'A':row['bomerang_common_name_count'],'B':row['syft_common_name_count'],'state':row['bomerang_state']}),flush=True)
 pkgfile.close();vulnfile.close();lookupfile.close()
 # Closed lexical declaration scope, independent of both tools: every named requirement in P02/requirements.txt.
 path=base/'inputs/scoped/P02/requirements.txt';named=[];excluded=[]
 for i,line in enumerate(path.read_text(encoding='utf-8').splitlines(),1):
  s=line.strip()
  if not s or s.startswith('#'):continue
  if s.startswith('-e .'):excluded.append({'line':i,'kind':'editable local project/extras; outside named-PyPI lexical scope'});continue
  req=Requirement(s);pins=[x.version for x in req.specifier if x.operator=='==' and '*' not in x.version]
  if len(pins)!=1:raise RuntimeError('Closed declaration scope is not all exact pins')
  named.append({'line':i,'ecosystem':'pypi','name':canonicalize_name(req.name),'version':pins[0],'marker':str(req.marker) if req.marker else None,'evidence':s})
 tname={('pypi',r['name']) for r in named};tver={('pypi',r['name'],r['version']) for r in named}
 for system in ['a','b']:
  rs=loaded_selected['P02'][system];pred=[r for r in rs if r.get('ecosystem')=='pypi' and any(relsource(p)=='requirements.txt' for p in r.get('source_files',[])) and (system=='b' or r['layer']=='declaration')]
  bounded.append({'id':'P02','tool':'bomerang' if system=='a' else 'syft','scope':'complete lexical named exact-pin declarations in root requirements.txt; all markers observed, editable self reference excluded; not installed/active/transitive truth','complete_for_this_scope':True,'policy_status':'analysis-only explicitly bounded scope; no change to full-project evaluation policy','source_path':'inputs/scoped/P02/requirements.txt','source_sha256':sha(path),'truth_evidence':named,'excluded_source_lines':excluded,'prediction_source':'declaration layer' if system=='a' else 'artifact locations attributed exactly to root requirements.txt','name':metrics(tname,{key(r) for r in pred}),'name_version':metrics(tver,{key(r,True) for r in pred})})
 # Requests closed static install_requires list, AST only. Never execute setup.py.
 source=base/'inputs/scoped/P03/setup.py';tree=ast.parse(source.read_text(encoding='utf-8'));assigns=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='requires' for x in n.targets)]
 assert len(assigns)==1 and isinstance(assigns[0].value,ast.List)
 literals=ast.literal_eval(assigns[0].value);calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='setup'];assert any(any(k.arg=='install_requires' and isinstance(k.value,ast.Name) and k.value.id=='requires' for k in n.keywords) for n in calls)
 # Guard against mutation/reassignment anywhere: no Store of requires outside this assignment, no method call on it.
 stores=[n for n in ast.walk(tree) if isinstance(n,ast.Name) and n.id=='requires' and isinstance(n.ctx,ast.Store)]
 mutations=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='requires']
 assert len(stores)==1 and not mutations
 targets={('pypi',canonicalize_name(Requirement(s).name)) for s in literals}
 for system in ['a','b']:
  rs=loaded_selected['P03'][system];obs=[r for r in rs or [] if r.get('ecosystem')=='pypi' and (system=='b' or r['layer']=='graph')];seen={key(r) for r in obs};hit=targets&seen
  bounded.append({'id':'P03','tool':'bomerang' if system=='a' else 'syft','scope':'four complete static install_requires declarations in setup.py; name-presence recall only; predicted transitive/other scopes not independently labeled','source_path':'inputs/scoped/P03/setup.py','source_sha256':sha(source),'line':assigns[0].lineno,'truth_evidence':literals,'complete_for_direct_declaration_list':True,'full_project_truth_complete':False,'precision':None,'F1':None,'known_direct_names':len(targets),'found_direct_names':len(hit),'direct_name_recall':len(hit)/len(targets),'direct_name_omission_rate':len(targets-hit)/len(targets),'missing':sorted(targets-seen)})
 # Reference investigation: observed identity and relation mappings, no counterfactual execution.
 oldrefs=read(old/'syft-reference-integrity-findings.private.json')
 for entry in oldrefs:
  folder=(base/entry['path']).parent;syft=read(folder/'syft.json');cdx=read(folder/'syft.cdx.json');gr=read(folder/'grype.json');ident=entry['path'].split('/')[2];repeat=int(folder.parent.name.split('-')[1]);art=syft.get('artifacts',[])
  refs=set()
  def walk(v):
   if isinstance(v,dict):
    if 'bom-ref' in v:refs.add(v['bom-ref'])
    for z in v.values():walk(z)
   elif isinstance(v,list):
    for z in v:walk(z)
  walk(cdx)
  for ref in entry['dangling_refs']:
   rid=ref.split('package-id=')[-1] if 'package-id=' in ref else ref;hits=[r for r in art if r.get('id')==rid or r.get('purl')==ref];rels=[r for r in syft.get('artifactRelationships',[]) if r.get('parent')==rid or r.get('child')==rid]
   matches=[m for m in gr.get('matches',[]) if m['artifact'].get('purl')==ref or m['artifact'].get('id')==rid];components=cdx.get('components',[])
   row={'id':ident,'repeat':repeat,'reference':ref,'raw_target_id':rid,'reference_defined':ref in refs,'raw_artifact_exact_target_present':bool(hits),'raw_relationship_n':len(rels),'raw_relationship_types':dict(collections.Counter(r['type'] for r in rels)),'cdx_affected_dependency_nodes':entry['dependency_nodes'],'schema_valid':vchecks[entry['path']]['schema_valid'],'reference_integrity_valid':False,'raw_artifact_rows':len(art),'cdx_component_rows':len(components),'grype_match_rows':len(gr.get('matches',[])),'grype_matches_exact_missing_identity':len(matches),'package_count_effect':'published package counts use actual artifacts/components, never dependency refs; absent refs are not inserted as detected packages','grype_impact':'observed CLI completed; missing-target vulnerability effect cannot be quantified without independent identity/truth or counterfactual execution; no claim of no effect','attribution':'observed Syft JSON relationship endpoints already lack artifact identity; exact project-root omission vs conversion root-reference mechanism remains unverified; do not assert upstream defect','source_case':folder.relative_to(base).as_posix()}
   rawrefs.append(row)
 # Additional cataloger observation supported by original source line, not automatically a policy-adjusted FP.
 extra=[]
 for ident in ['M04']:
  p=loaded_selected[ident]['b']
  for r in p:
   if r.get('normalized_name','').startswith('# To regenerate this file'):
    sf=relsource(r['source_files'][0]);file=base/'inputs/scoped'/ident/sf;lines=file.read_text(encoding='utf-8').splitlines();e=[{'line':i,'text':s} for i,s in enumerate(lines,1) if '# To regenerate this file' in s]
    extra.append({'id':ident,'raw_package_name':r['normalized_name'],'raw_version':r['resolved_version'],'purl':r.get('purl'),'found_by':r['raw_record'].get('foundBy'),'source_file':sf,'source_sha256':sha(file),'source_lines':e,'interpretation':'comment-looking source text appears as package observation; candidate cataloger false positive for team review, not automatically deleted or included in a global FP rate'})
 put(out/'data/syft-additional-observations.json',extra)
 put(out/'data/repository-comparison.json',rows);put(out/'data/execution-cases-121.json',cases);put(out/'data/failure-causes.json',causes);put(out/'data/timing-statistics.json',timings);put(out/'data/truth-coverage.json',truthrows);put(out/'data/bounded-scope-metrics.json',bounded);put(out/'data/syft-reference-review.json',rawrefs);put(out/'data/selected-pairs.json',selected)
 overview={'planned_primary_steps':120,'primary_steps_analyzed':sum(not r.get('additional') for r in records),'additional_M04':1,'preserved_total_steps':121,'A_repository_states':dict(collections.Counter(r['bomerang_state'] for r in rows)),'A_main_attempt_states':dict(collections.Counter(r['completion_class'] for r in records if r['system']=='bomerang' and not r.get('additional'))),'B_main_attempt_states':dict(collections.Counter(r['completion_class'] for r in records if r['system']=='syft-grype')),'B_repository_process_completed':20,'B_reference_flag_repositories':3,'B_reference_flag_cases':9,'full_independent_truth_repositories':sum(t['complete_project_truth'] for t in truthrows),'known_declaration_truth_repositories':sum(t['declaration_rows']>0 for t in truthrows),'cause_repository_counts':{k:sum(k in r['causes'] for r in causes) for k in ['api_input_limit','java_parser','python_parser','lock_conflict','unresolved_version','external_metadata','osv_failure','nvd_timeout','backend_integration','other']},'new_experiments':0,'application_or_policy_changes':0,'main_run':'full-system-01','M04_replacement_run':'M04-clean-replacement-01','all_metrics_scope_caveat':'closed lexical declarations only; all full-project accuracy and CVE metrics remain N/A'}
 put(out/'data/overview.json',overview)
 # Match original hashes; this only reads existing measurements and scoped files.
 errors=[];checked=0
 for rec in records:
  folder=base/rec['result_path'];manifest=read(folder/'artifact-manifest.json')
  for entry in manifest['artifacts']:
   p=folder/entry['path'];checked+=1
   if not p.is_file() or sha(p)!=entry['sha256']:errors.append({'path':p.relative_to(base).as_posix(),'reason':'artifact hash mismatch'})
 input_count=0
 for repo in repos:
  seal=read(base/'inputs/seals'/(repo['id']+'.json'))
  # The sealed relative path list is under files; verify upload archive too.
  if sha(base/'inputs/uploads'/(repo['id']+'.zip'))!=seal['input_zip_sha256']:errors.append({'id':repo['id'],'reason':'upload SHA mismatch'})
  for entry in seal.get('files',[]):
   p=base/'inputs/scoped'/repo['id']/entry['path'];input_count+=1
   if sha(p)!=entry['sha256']:errors.append({'id':repo['id'],'reason':'scoped file SHA mismatch','path':entry['path']})
 for entry in protected:
  if sha(base/entry['path'])!=entry['sha256']:errors.append({'path':entry['path'],'reason':'original input/document changed during analysis'})
 put(out/'private/preservation-check.json',{'artifact_files_checked':checked,'scoped_files_checked':input_count,'original_reference_files_checked':len(protected),'errors':errors,'measurement_reexecution':False,'original_input_or_output_modified':False if not errors else None})
 if errors:raise RuntimeError('Preservation mismatch; do not share results')
 put(out/'ANALYSIS-CHECKPOINT.json',{'phase':'quantitative data complete; figures/report/share preparation pending','completed_repository_ids':[r['id'] for r in rows],'preserved_measurements':121,'new_measurements':0})
 print(json.dumps(overview,ensure_ascii=True),flush=True)
if __name__=='__main__':main()
