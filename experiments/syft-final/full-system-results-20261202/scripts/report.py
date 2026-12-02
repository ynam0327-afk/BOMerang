from pathlib import Path
import argparse,collections,hashlib,html,json,math,re,shutil,statistics,sys,urllib.parse
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def put(p,d):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def mdtable(headers,rows):
 def c(v):
  if v is None:return 'N/A'
  if isinstance(v,float):return f'{v:.3f}'
  return str(v).replace('|','/').replace('\n',' ')
 return '\n'.join(['|'+'|'.join(headers)+'|','|'+'|'.join(['---']*len(headers))+'|']+['|'+'|'.join(c(x) for x in row)+'|' for row in rows])
LABELS={'success':'성공','partial_success':'부분 성공','failure':'실패'}
CAUSES={'api_input_limit':'API 입력 제한','java_parser':'Java/Gradle 탐지 범위','python_parser':'Python 입력 발견','lock_conflict':'Lock 충돌/선택','unresolved_version':'버전 미확정','external_metadata':'외부 메타데이터 조회 실패','osv_failure':'OSV 조회 실패','nvd_timeout':'NVD timeout','backend_integration':'백엔드 600초 시간 예산','other':'모듈 간 버전/환경 충돌'}
def formatrange(r):
 return 'N/A' if r is None else str(r[0]) if r[0]==r[1] else str(r[0])+'–'+str(r[1])
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--base',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();base=a.base.resolve();out=a.out.resolve();share=out/'github-share'
 if not out.is_relative_to(base/'analysis'):raise RuntimeError('Unsafe output location')
 rows=read(out/'data/repository-comparison.json');cases=read(out/'data/execution-cases-121.json');timing=read(out/'data/timing-statistics.json');truth=read(out/'data/truth-coverage.json');bounded=read(out/'data/bounded-scope-metrics.json');causes=read(out/'data/failure-causes.json');refs=read(out/'data/syft-reference-review.json');ov=read(out/'data/overview.json')
 lookup={(r['id'],r['system']):r for r in timing};rmap={r['id']:r for r in rows};fig=out/'figures';fig.mkdir(exist_ok=True)
 sys.path.insert(0,str(out/'.plot-deps'));import matplotlib;matplotlib.use('Agg');import matplotlib.pyplot as plt;import numpy as np
 matplotlib.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'svg.fonttype':'none','svg.hashsalt':'BOMerang-final-analysis-20261202'})
 A='#007C91';B='#D67D00';G='#419B68';RED='#BF4055';GRAY='#7E8794';plots=[];previews=[]
 def save(f,name,title,caption):
  f.canvas.draw()
  from PIL import Image
  image=Image.fromarray(np.asarray(f.canvas.buffer_rgba()).copy()).convert('RGB');image.thumbnail((650,650));previews.append(image)
  f.savefig(fig/(name+'.svg'),format='svg',bbox_inches='tight',metadata={'Date':None,'Description':caption});plt.close(f);plots.append({'file':'figures/'+name+'.svg','title':title,'caption':caption})
 # 1. Original completion classes preserved; quality flags separate.
 f,ax=plt.subplots(1,2,figsize=(11,3.8),layout='constrained')
 for axis,values,labels,title in [(ax[0],[[8,5,7],[20,0,0]],['BOMerang','Syft + Grype'],'Repository execution/analysis classification'),(ax[1],[[17,3]],['Syft SBOMs'],'Independent artifact reference review')]:
  left=np.zeros(len(labels));cols=[G,'#E4AD4A',RED] if axis is ax[0] else [G,'#E4AD4A'];names=['Success','Partial','Failure'] if axis is ax[0] else ['No reference flag','Reference flag']
  for j,color in enumerate(cols):
   data=[v[j] for v in values];axis.barh(labels,data,left=left,color=color,label=names[j])
   for i,v in enumerate(data):
    if v:axis.text(left[i]+v/2,i,str(v),ha='center',va='center',color='white',fontweight='bold')
   left+=data
  axis.set_xlim(0,20);axis.set_xlabel('Repositories');axis.set_title(title,fontsize=11);axis.legend(loc='upper center',bbox_to_anchor=(.5,-.2),ncol=3,fontsize=8)
 save(f,'01-execution-status','실행 상태와 산출물 품질','원래 성공 8/부분5/실패7 및 Syft CLI 완료20 판정을 보존. 참조 문제3은 독립 품질 경고다.')
 # 2. Common ecosystem names, missing is not zero. All-observation layer shown separately.
 f,axes=plt.subplots(1,2,figsize=(13,10),layout='constrained',sharey=True);y=np.arange(20)
 for axis,col,title in [(axes[0],'bomerang_common_name_count','A graph vs B observed artifacts'),(axes[1],'bomerang_observed_all_layers_names','A all observed layers vs B observed artifacts')]:
  av=[r[col] or 0 for r in rows];bv=[r['syft_common_name_count'] for r in rows];axis.barh(y-.18,av,.34,color=A,label='BOMerang');axis.barh(y+.18,bv,.34,color=B,label='Syft')
  for i,r in enumerate(rows):
   if r[col] is None:axis.text(5,i-.18,'N/A: API limit',color=RED,va='center',fontsize=8)
   elif r[col]==0:axis.plot(0,i-.18,'o',mfc='white',mec=A)
  axis.set_title(title,fontsize=11);axis.set_xlabel('Unique (ecosystem, name), Maven + PyPI');axis.grid(axis='x',alpha=.2);axis.legend(fontsize=8)
 axes[0].set_yticks(y,[r['id']+' '+r['repository'].split('/')[-1] for r in rows]);axes[0].invert_yaxis()
 save(f,'02-package-names','패키지 이름 탐지 개수','Maven/PyPI 공통 범위. 왼쪽은 A graph, 오른쪽은 A의 모든 관찰 layer다. API 실패는 N/A, 빈 graph는 실제 관찰값 0이며 정확도가 아니다.')
 # 3. Observed overlap, no ground-truth interpretation.
 paired=[r for r in rows if r['common_name_count'] is not None];f,axes=plt.subplots(1,2,figsize=(12,7),layout='constrained',sharey=True);yy=np.arange(len(paired))
 for axis,dimension,title in [(axes[0],'graph_name','(ecosystem, name)'),(axes[1],'nonempty_reported_version_text','(ecosystem, name, nonempty version text)')]:
  comps=[read(out/'data/package-differences'/(r['id']+'.json'))[dimension] for r in paired];left=np.zeros(len(paired))
  for key,color,label in [('a_only_count',A,'BOMerang only'),('intersection',G,'Common'),('b_only_count',B,'Syft only')]:
   vals=[c[key] for c in comps];axis.barh(yy,vals,left=left,color=color,label=label);left+=vals
  axis.set_xlabel('Observed unique keys');axis.set_title(title,fontsize=10);axis.legend(fontsize=8)
 axes[0].set_yticks(yy,[r['id'] for r in paired]);axes[0].invert_yaxis()
 save(f,'03-set-overlap','이름·버전 관찰 집합 일치','비교 가능한13개 저장소. 우측은 비어 있지 않은 보고 버전 문자열이며 확정 버전 정답/버전 정확도가 아니다. 미확정 null을 포함한 기존 키집계는 JSON에 별도 보존.')
 # 4. By language: comparable pairs only for package totals.
 f,axes=plt.subplots(1,2,figsize=(11,4.5),layout='constrained');types=['Python','Java','Java+Python'];xx=np.arange(3);left=np.zeros(3)
 for state,color in [('success',G),('partial_success','#E4AD4A'),('failure',RED)]:
  vals=[sum(r['type']==t and r['bomerang_state']==state for r in rows) for t in types];axes[0].bar(xx,vals,bottom=left,color=color,label=state);left+=vals
 axes[0].set_xticks(xx,types);axes[0].set_ylabel('Repositories');axes[0].set_title('BOMerang classification by declared cohort');axes[0].legend(fontsize=8)
 av=[sum(r['bomerang_common_name_count'] for r in paired if r['type']==t) for t in types];bv=[sum(r['syft_common_name_count'] for r in paired if r['type']==t) for t in types];ns=[sum(r['type']==t for r in paired) for t in types]
 axes[1].bar(xx-.18,av,.34,color=A,label='BOMerang graph');axes[1].bar(xx+.18,bv,.34,color=B,label='Syft artifacts');axes[1].set_xticks(xx,[t+'\npairs='+str(n) for t,n in zip(types,ns)]);axes[1].set_ylabel('Sum of per-repository common-scope names');axes[1].set_title('Paired available inputs only');axes[1].legend(fontsize=8)
 save(f,'04-language-cohorts','언어 유형별 결과','고정 코호트 Python5/Java5/다중언어10. 오른쪽은 양쪽 산출물이 있는5/4/4개만 합산하며 서로 다른 저장소의 같은 이름을 별도 계수한다.')
 # 5. Multi-label cause counts.
 eng=['API input limit','Java / Gradle discovery','Python discovery','Lock selection conflict','Unresolved version','External metadata failure','OSV lookup failure','NVD timeout','Backend time budget','Module/version conflict'];vals=list(ov['cause_repository_counts'].values())
 f,axis=plt.subplots(figsize=(9,5.2),layout='constrained');axis.barh(eng,vals,color=[RED if i==0 else A for i in range(len(vals))]);axis.invert_yaxis();axis.set_xlabel('Repositories with recorded evidence (multi-label)')
 for i,v in enumerate(vals):axis.text(v+.06,i,str(v),va='center')
 axis.set_xlim(0,max(vals)+1);axis.set_title('Recorded failure and limitation categories')
 save(f,'05-failure-causes','실패·제한 원인 분포','복수 원인 허용. 미실행 API 제한7개에서 parser 결함이 없다고 판정한 것이 아니라 평가할 수 없다는 뜻이다. 버전 미확정8은 실행 성공과 공존한다.')
 # 6. Times, logarithmic and N/A; hollow = partial analysis.
 f,axis=plt.subplots(figsize=(11,10),layout='constrained');axis.set_xscale('log');axis.set_xlim(left=.25)
 for i,r in enumerate(rows):
  for sysname,color,dy in [('bomerang',A,-.14),('syft-grype',B,.14)]:
   t=lookup[(r['id'],sysname)]['normal_pipeline_boundary_seconds'];m=t['median']
   if m is None:
    if sysname=='bomerang':axis.text(.33,i+dy,'N/A',color=RED,va='center',fontsize=8)
    continue
   hollow=sysname=='bomerang' and r['bomerang_state']!='success'
   axis.errorbar(m,i+dy,xerr=[[m-t['min']],[t['max']-m]],fmt='o',color=color,mfc='white' if hollow else color,capsize=3,label=sysname if i==0 else None)
 axis.set_xlim(.25,max(r['normal_pipeline_boundary_seconds']['max'] or 0 for r in timing)*1.35)
 axis.set_yticks(range(20),[r['id'] for r in rows]);axis.invert_yaxis();axis.grid(axis='x',alpha=.2);axis.set_xlabel('Seconds, log scale; median and observed min–max');axis.set_title('API POST vs input-prepare + Syft CLI + Grype CLI');axis.legend()
 save(f,'06-processing-time','정상 처리 시간','A API POST와 B CLI 단계 합의 경계가 다르다. 빈 그래프/lock충돌 등 부분 분석의 시간은 빈 원으로 표시하며 성능 우위가 아니다. 실패·서비스부분실패·M04절전2회차 제외; M04추가1회 포함.')
 # 7. Independent truth availability.
 f,axis=plt.subplots(figsize=(10,8),layout='constrained');old=[r['known_positive_names'] for r in truth];new=[4 if r['id']=='P03' else 0 for r in truth];yy=np.arange(20)
 axis.barh(yy,old,color=GRAY,label='Pre-existing partial declarations');axis.barh(yy,new,left=old,color=A,label='Newly verified closed direct-name list');axis.set_yticks(yy,[r['id'] for r in truth]);axis.invert_yaxis();axis.set_xscale('symlog',linthresh=10);axis.set_xlabel('Independent declared names (symlog); not total dependency truth');axis.set_title('Complete project / resolved closure truth: 0 of 20');axis.legend(fontsize=8)
 save(f,'07-independent-truth','독립 정답 확보 범위','기존 부분 선언의 양성 근거가 있는 저장소는 18개다. Requests의 기존 개발 선언 6개에 정적 runtime 직접 선언 4개를 추가했으며, 저장소 수는 여전히 18개다. 완전한 프로젝트정답0/20. HTTPX폐쇄선언 범위15이름/16pin은 별도 제한평가.')
 # 8. Security lookup burden in normal API samples.
 eligible=[r for r in rows if lookup[(r['id'],'bomerang')]['lookup_share_of_API']['n']];yy=np.arange(len(eligible));med=[100*lookup[(r['id'],'bomerang')]['lookup_share_of_API']['median'] for r in eligible];f,axis=plt.subplots(figsize=(9,6),layout='constrained');axis.barh(yy,med,color=A);axis.set_yticks(yy,[r['id'] for r in eligible]);axis.invert_yaxis();axis.set_xlim(0,105);axis.set_xlabel('Median per-sample OSV/NVD query time / API request time (%)')
 for i,v in enumerate(med):axis.text(min(v+1,99),i,f'{v:.1f}%',va='center',fontsize=8)
 axis.set_title('Observed lookup burden; not causal speedup prediction')
 save(f,'08-lookup-time-share','OSV·NVD 조회 시간 비중','정상 완료 표본별 조회시간/API시간 비율의 중앙값. 조회 생략·빈 그래프의 작은 비중은 보안 분석이 효율적이라는 뜻이 아니다. 네트워크 제거 시 속도 향상을 추정하지 않는다.')
 from PIL import Image,ImageDraw
 heights=[max(previews[i].height,previews[i+1].height if i+1<len(previews) else 0)+30 for i in range(0,len(previews),2)]
 contact=Image.new('RGB',(1340,sum(heights)+20),'white');draw=ImageDraw.Draw(contact);ypos=10
 for i,image in enumerate(previews):
  col=i%2
  if col==0 and i:ypos+=heights[i//2-1]
  contact.paste(image,(10+col*670,ypos+20));draw.text((10+col*670,ypos),str(i+1)+'. '+plots[i]['file'],fill='black')
 contact.save(out/'private/figures-review.png')
 put(out/'data/figure-index.json',plots)
 # Vulnerability quantities use explicit normalized ecosystem/name/version/advisory keys.
 def identity(r):
  p=r.get('purl') or ''
  if p.startswith('pkg:'):
   typ,rest=p[4:].split('/',1);name=urllib.parse.unquote(rest.split('?',1)[0].split('@',1)[0])
   return typ,name.replace('/',':',1) if typ=='maven' else re.sub('[-_.]+','-',name.lower()) if typ=='pypi' else name
  return r.get('ecosystem','unknown'),r.get('name','')
 quantities={};bycase={}
 with (out/'private/vulnerabilities.all-121.jsonl').open(encoding='utf-8') as src:
  for line in src:
   r=json.loads(line);bycase.setdefault(r['case'],[]).append(r)
 for c in cases:
  rs=bycase.get(c['case'],[]);cs=[r for r in rs if identity(r)[0] in {'maven','pypi'}];keys={(identity(r)[0],identity(r)[1],r.get('version'),r['vulnerability_id']) for r in cs}
  quantities[c['case']]={'id':c['id'],'repeat':c['repeat'],'system':c['system'],'raw_final_match_rows':c['raw_vulnerability_rows'],'common_match_rows':len(cs) if c['raw_vulnerability_rows'] is not None else None,'common_unique_package_version_advisory_ids':len(keys) if c['raw_vulnerability_rows'] is not None else None,'common_unique_advisory_ids':len({r['vulnerability_id'] for r in cs}) if c['raw_vulnerability_rows'] is not None else None,'version_confidence_match_rows':dict(collections.Counter(r.get('version_status','unresolved') for r in cs)),'accuracy':None}
 put(out/'data/vulnerability-quantities.json',list(quantities.values()))
 # Slim source and handoff file inventory. No whole sources, input ZIPs, cache, env or backup in transfer plan.
 source_index=[];raw_transfer=[]
 for c in cases:
  folder=base/c['case'];paths={}
  for name in ['graph.json','sbom.json','analysis/scan.json','analysis/normalized.json','analysis/matched.json','analysis/priority.json','result.json','syft.json','syft.cdx.json','grype.json','packages.normalized.json','outcome.json','artifact-manifest.json','events.jsonl']:
   p=folder/name
   if p.exists():
    ent={'path':p.relative_to(base).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size};paths[name]=ent;raw_transfer.append(ent)
  source_index.append({'id':c['id'],'repeat':c['repeat'],'system':c['system'],'status':c['status'],'http_status':c['http_status'],'original_files':paths,'environment_reference':'reports/environment.private.json','independent_truth_reference':'inputs/frozen/ground-truth/'+c['id']+'.json'})
 put(out/'data/source-index.json',source_index);put(out/'private/raw-transfer-manifest.json',raw_transfer)
 # Current independent evidence summary alongside the frozen partial truth.
 current=[]
 for t in truth:
  t=dict(t);t['additional_verified_scope']='P02 lexical requirements named declarations (15 names / 16 exact pins)' if t['id']=='P02' else 'P03 four static install_requires names; recall-only' if t['id']=='P03' else None;t['any_independent_positive_evidence']=t['known_positive_names']>0;t['additional_positive_names']=4 if t['id']=='P03' else 0;t['current_known_positive_names']=t['known_positive_names']+t['additional_positive_names'];current.append(t)
 put(out/'data/independent-truth-current.json',current)
 # Main report: numeric data and portable relative provenance, no local home paths.
 docs={}
 lines=['# BOMerang 전체 시스템 비교실험 정밀 분석','',
 '분석 기준일: 2026-12-02 (Asia/Seoul). 기존 full-system-01 120단계와 M04-clean-replacement-01 추가1회만 분석했다. 새 본실험·파서·취약점·위험도·기존 평가 정책 변경은 0건이다. 분석 산출물은 기존 결과와 별도의 analysis/final-results-01에 저장했다.','',
 '## 핵심 결과','',
 '- BOMerang 저장소 기준 성공8·부분 성공5·실패7, 본실험60회 기준 성공26·부분12·실패22다. 추가M04정상1회는 별도 표본으로만 사용했다.',
 '- Syft·Grype20개/60회 프로세스 완료. J02/M01/M02의9개 SBOM은 공식 스키마 통과와 별개로 미정의dependency ref가 반복된다.',
 '- 전체 프로젝트/설치환경/전이 의존성 독립 완전 정답은0/20이므로  전체 Precision/Recall/F1/누락률 및 CVE 정확도는N/A다.',
 '- HTTPX root requirements.txt의 폐쇄된 이름15개·이름/버전16개 선언 추출은 양쪽 P/R/F1=1.000, 누락률0.000이다. Requests의 정적 직접선언4개 이름은 양쪽0/4이며 해당범위 Recall0/누락률1.000이다. 프로젝트 전체 지표로 확장하지 않는다.',
 '- 정상M04 API값은210.155,200.864,198.560초. 절전 영향2회차 API10,278.678초는 원본 보존 후 정상 통계에서만 제외했다.','',
 '## 집계 단위와 표본 선택','',
 '공통 범위는 Maven/PyPI다. 이름 기준은 (생태계, 기존 정규화 이름)이며 PyPI는PEP503, Maven은case보존 group:artifact를 유지한다. bare name 일치는보조수치다. 버전 기준은기존 (생태계,이름,resolved_version) 키 집계와 비어 있지 않은 버전 문자열, A confirmed 버전 문자열의B보고값 일치를 구분한다. null/placeholder 일치나B의inferred 상태를 확정 버전 정확도로 바꾸지 않는다.',
 '원본Agraph행수와 B모든생태계artifact행수는 중복·범위가달라 직접적인 정확도 비교대상이 아니다. 공통 생태계의 unique 이름을 기본 비교하고, Agraph/lock_observation/declaration을 합친 전체 관찰 이름수도 별도 제공한다. P05는graph0이지만lock관찰85행이 있다.',
 '대표 쌍은 A정규화 출력이 존재하는 가장 이른회차와 같은 B회차다. M03만2회차이며 서비스부분실패를표시한다. A결과가없는7개는B1회차만기록하고 교집합·차집합·A탐지수는N/A다. 모든121회 개별값은 data/execution-cases-121.json에 있다.','',
 '## 20개 종합 비교 — 공통 생태계 이름','']
 lines.append(mdtable(['ID','저장소','유형','A상태','B실행/참조','Agraph행','B전체artifact행','A이름','B이름','공통','A만','B만','A전체 관찰이름'],[[r['id'],r['repository'],r['type'],LABELS[r['bomerang_state']],'완료/경고' if r['syft_reference_warning'] else '완료',r['bomerang_raw_graph_rows'],r['syft_raw_artifact_rows_all_ecosystems'],r['bomerang_common_name_count'],r['syft_common_name_count'],r['common_name_count'],r['bomerang_only_name_count'],r['syft_only_name_count'],r['bomerang_observed_all_layers_names']] for r in rows]))
 lines+=['','A만/B만 실제 패키지 목록과 공통 목록: data/package-differences/<ID>.json. API실패에서 B만을A누락으로계수하지 않았다.','',
 '## 버전·취약점·처리 시간','']
 lines.append(mdtable(['ID','이름/버전키 일치(null포함)','비어있지않은 버전문자열 일치','A확정 버전 문자열 일치','A취약점행(회차범위)','B전체match행(대표)','A공통match행','B공통match행','A정상API중앙값초','B정상CLI단계합초'],[[r['id'],r['name_version_key_matches_with_null'],r['nonempty_version_text_matches'],r['A_confirmed_version_text_matches'],formatrange(r['bomerang_vulnerability_rows_range']),r['grype_matches_selected_all_ecosystems'],r['A_common_vulnerability_matches'],r['B_common_vulnerability_matches'],r['A_normal_API_median'],r['B_normal_CLI_pipeline_median']] for r in rows]))
 lines+=['','취약점 행수는CVE고유개수/확정취약점개수와 다르다. 같은CVE가여러패키지에 있을수있다. 생태계·정규화이름·버전·원advisory ID의중복제거집계는 data/vulnerability-quantities.json, 별칭·버전근거는 담당자JSONL에 있다. M03의7–91행 차이는외부OSV/NVD성공률차이를포함하므로 대표7행을안전성으로해석하지 않는다.','',
 '## 고정 커밋과 입력','']
 lines.append(mdtable(['ID','고정SHA','scope/input SHA근거'],[[r['id'],r['commit'],'inputs/frozen/commands/scopes/'+r['id']+'.json ; inputs/seals/'+r['id']+'.json'] for r in rows]))
 lines+=['','upstream/실제입력ZIP/범위SHA와파일별SHA는기존seal을그대로유지했다. 원본 결과13,367파일·scoped입력75,735파일 및참조문서323개 검증에서오류0건이다. private/preservation-check.json 및보호목록을확인한다.','',
 '## 실패·부분 성공·성공의 제한 분석','',
 '분류는복수원인을허용한다. API상한으로파서가실행되지않은7개는파서정확도분모에서제외한다. 실행 성공도 독립 정답검증/버전확정/모든보안 조회성공을보장하지않는다.','']
 lines.append(mdtable(['ID','상태','확인된원인/제한','해석'],[[r['id'],LABELS[r['state']],', '.join(CAUSES[k] for k in r['causes']) or '현재기록에서확인된분류원인없음','API차단으로파서미평가' if not r['assessed_parser_outputs'] else '원본진단과버전근거참조; 결함단정금지'] for r in causes]))
 lines+=['','세부근거: CAUSE-ANALYSIS.ko.md / data/failure-causes.json. API입력제한7, 버전미확정8, Java탐지범위1, Python입력발견1, Lock충돌1, OSV실패1, NVDtimeout2, 백엔드시간예산1, 모듈환경충돌3이다. 합계는20과일치할필요가없다. 외부PyPI메타데이터조회실패는현재저장기록에서확인0이며 이를모든외부조회가완전했다고주장하지않는다.','',
 '## 정량 정확도 산출 범위','']
 for r in bounded:
  if r['id']=='P02':
   lines.append(f"- P02 {r['tool']}: 완전히열거한root requirements.txt의이름 {r['name']['truth_n']} / 이름·버전 {r['name_version']['truth_n']}; 이름 TP/FP/FN={r['name']['TP']}/{r['name']['FP']}/{r['name']['FN']}, 버전 TP/FP/FN={r['name_version']['TP']}/{r['name_version']['FP']}/{r['name_version']['FN']}. 이름및버전 Precision/Recall/F1=1.000,누락률0.000. editable자기프로젝트참조는제외하고비활성marker도선언관찰로포함했다.")
  else:lines.append(f"- P03 {r['tool']}: setup.py의독립정적install_requires {r['known_direct_names']}이름중{r['found_direct_names']}개탐지. 해당목록이름Recall={r['direct_name_recall']:.3f},누락률={r['direct_name_omission_rate']:.3f}. 출력의전이/다른선언범위가독립라벨링되지않아Precision/F1은N/A, 확정 버전정답은없다.")
 lines+=['','이것은추가실행이아닌원본입력의정적검증이다. setup.py를import/exec하거나 외부빌드를실행하지않았다. 기존전체 프로젝트정책을대체하지않는후향적·제한범위분석이다. P02한범위와 P03네이름으로전체20개정확도를외삽하지않는다. 나머지부분정답의known-positive coverage는정답에있는양성의발견률일뿐전체Recall/Precision이아니다. API미실행은 부분양성커버율도N/A다.',
 '저장소별추가정답·도구·환경은 GROUND-TRUTH-REVIEW.ko.md / data/independent-truth-current.json. 기존 양성 선언의 근거가 있는 저장소는 18개다. Requests에 runtime 직접 선언 4개 근거를 추가해도 저장소 수는 18개이며, 전체 환경의 완전 정답은 0개다.','',
 '## 처리 시간 해석','',
 'A기본은FastAPI TestClient API POST, B기본은입력준비/해시+Syft CLI+Grype CLI의합이다. 별도worker wall에는정규화·결과복사·다운로드등관측오버헤드가포함돼기본경계와같지않다. API다운로드·브라우저·Nginx/AWS시간을포함한동일한사용자체감시간비교가아니다. 직접비교가능한엄격한동일단계는없어N/A로기록하고, 가장가까운A dependency+SBOM와B Syft단계는불일치경계를명시한후보값만제공했다.',
 '정상 시간은 source completed이며절전제외를통과한표본이다. P03/P05/J04의빈그래프·충돌시간도실행시간원본으로남지만정상기능성능우위로해석하지않는다. source partial_service_failure·timeout·413은정상통계에서제외하고개별상태로보존한다. M06정상2표본, M03정상0표본이다. 추가정상측정은하지않았다.',
 'OSV/NVD질의시간/API시간비중은표본별비율의중앙값으로계산했다. Flask약97.9%, Poetry97.4%, M04약71.3%, M05약70.3%, M06약92.0%이며현재네트워크·익명NVDthrottle·warm DB조건의관측이다. 네트워크를제거한성능을추정하지않는다. M03부분 성공2회와실패1회의시간은 TIMING-ANALYSIS.ko.md에별도수록했다.',
 'Grype DB는고정warm, OSV/NVD는온라인시점이다. 초기B측일부회차의fresh ZIP해제와후기검증scoped재사용은input_preparation_modes로분리한다. 이전조건차이때문에입력준비시간을같은프로토콜값으로간주하지않는다.','',
 '## Syft·Grype 기술 검토','',
 'J02/M01/M02의실제미정의ref·raw relationship·artifact존재·schema/reference구분은 SYFT-REFERENCE-REVIEW.ko.md에기록했다. 현재참조문제는원본Syft JSON관계에서target artifact가없는현상도함께관측된다. root프로젝트표현누락/변환경로원인을단정할근거는부족하다. Grype는완료됐지만누락된노드의취약점영향을정답이나반사실실행없이정량화할수없다.',
 '추가로M04 Gradle lock의주석문구가package로관찰된사례를원문줄과대조했다. data/syft-additional-observations.json에후보오탐으로기록하고자동삭제/전역FP율계산은하지않았다.','',
 '## 표·그래프','']
 for p in plots:lines+=['',f"### {p['title']}",'',f"![{p['title']}]({p['file']})",'',p['caption']]
 lines+=['','## 팀 전달 및 공유','',
 'VULNERABILITY-HANDOFF.ko.md에121회 SBOM/OSV/NVD/Grype경로·PURL/버전/상태·ID/별칭·조회결과·추가정답요건을정리했다. 정규화자료는private/package-lookups.all-121.jsonl, packages.all-121.jsonl, vulnerabilities.all-121.jsonl이며최종CVE정확도판정은담당팀원과합의한다.',
 'github-share/는별도준비브랜치자료에연결할수있는선별공유패키지다. 원본backup/source/inputs/cache/env/서버설정은포함하지않았다. 대용량원본은파일별해시가있는private/raw-transfer-manifest.json으로필요한결과파일만내부접근제어저장소에전달하는계획이며이번에업로드하지않았다.',
 '개선검토대상은Requests입력발견·Retrofit Gradle별칭범위·관계참조표현과API오류전달/진단이다. API상한·외부rate/timeout·캐시·resolve_maven=false·Lock선택·모듈환경합의는운영/실험조건의한계와분리한다. 원인을완전히분리하지못한Syft현상을도구 자체 결함으로단정하지않는다. GitHub commit/push/main 병합·AWS변경은0건이다.']
 docs['FINAL-ANALYSIS.ko.md']='\n'.join(lines)+'\n'
 # Cause details.
 l=['# 저장소별 원인과 개선 검토','',
 '성공8/부분5/실패7의기존판정을유지한다. 복수라벨은관측된증거이며모든라벨이구현결함을뜻하지않는다. 실패 입력의파서관찰값은N/A다.']
 for c in causes:
  r=rmap[c['id']];l+=['',f"## {c['id']} {r['repository']} — {LABELS[c['state']]}",'']
  if not c['causes']:l.append('현재분류기준에서확인된원인없음. 정확도나완전성을검증한의미는아니다.')
  for k,v in c['causes'].items():l+=['',f"**{CAUSES[k]}**",json.dumps(v,ensure_ascii=False,indent=2)]
  l+=['','입력 파일/ZIP/해제크기와예측한도: '+json.dumps(c['input_limits'],ensure_ascii=False)]
 l+=['','## 수정 검토와 운영 제한의 구분','',
 '구현/기능범위검토: P03 setup.py 정적직접의존성발견누락, J04 libs.* alias Gradle선언범위, HTTP200빈결과의명시적커버리지진단. 이분석에서수정하지않았다.',
 '의도된정책/입력설정: P05복수Lock명시선택, resolve_maven=false에따른미확정 버전, 서로다른모듈/환경pin을합산한충돌. 자동해소를결함수정으로가정하지않는다.',
 '운영상한: ZIP/API파일수·용량, 백엔드600초, NVD익명throttle/timeout 및OSV연결오류. 실패를 의존성 누락률로 환산하지 않는다.',
 '미확정원인: Syft raw관계target과CycloneDX ref 불일치의root표현/변환구현원인 및실제취약점영향. 독립근거추가전도구결함/취약점미탐으로단정하지않는다.']
 docs['CAUSE-ANALYSIS.ko.md']='\n'.join(l)+'\n'
 # Truth per repository.
 l=['# 독립 정답과 정확도 산출 범위','',
 '20개전체closure/환경완전 정답없음. 기존partial complete=false/scope_approved=false를승격하지않았다. 아래추가정적검증은한정된필드/파일선언관찰에만완전하다.','',
 mdtable(['범위','도구','이름TP/FP/FN','이름·버전TP/FP/FN','Precision','Recall','F1','누락률'],[[r['scope'],r['tool'],str((r['name']['TP'],r['name']['FP'],r['name']['FN'])),str((r['name_version']['TP'],r['name_version']['FP'],r['name_version']['FN'])),r['name']['precision'],r['name']['recall'],r['name']['F1'],r['name']['omission_rate']] for r in bounded if r['id']=='P02']),
 '',
 'P03의 정적 install_requires 직접 의존성 4개 중 양쪽에서 0개가 관찰됐다. 이 네 선언에 한정한 Recall은 0%, 누락률은 100%이며 Precision/F1 및 버전 지표는 N/A다. AST를 정적으로 읽었으며 setup.py는 실행하지 않았다.']
 for t in current:
  l+=['',f"## {t['id']} {rmap[t['id']]['repository']}",'',
  f"기존 선언 행 {t['declaration_rows']} / 독립 양성 이름 {t['known_positive_names']} / literal pin 행 {t['literal_pin_rows']} / Lock 후보: "+', '.join(t['lock_candidates']),
  '전체 정확도산출불가: '+t['coverage_statement']+'; 완전 정답=false, 설치/전이/활성환경검증없음. '+('또한 실제 API실행차단으로A예측집합이없음.' if t['cannot_evaluate_api_pipeline'] else ''),
  '추가필요: '+'; '.join(t['needed_truth']),
  '도구: '+t['tools'],'기술제약: '+t['technical_constraints'],'환경: '+t['environment'],
  '이번추가검증범위: '+str(t['additional_verified_scope'])]
 l+=['','정의: TP=prediction∩truth, FP=prediction−truth, FN=truth−prediction. Precision=TP/(TP+FP), Recall=TP/(TP+FN), F1=2PR/(P+R), 누락률=FN/(TP+FN). 분모정의불가및불완전전체정답은N/A. 부분known-positive coverage의나머지예측은FP로라벨링하지않는다. 미실행은 FN0/누락100으로바꾸지않는다.']
 docs['GROUND-TRUTH-REVIEW.ko.md']='\n'.join(l)+'\n'
 # Timing.
 l=['# 처리 시간 상세','',
 '단위초. 기본A=API POST, B=입력준비+Syft CLI+Grype CLI. 정상source completed 표본만사용하되분석부분 성공(빈그래프등)과동일의미가아니다. 모/표본표준편차를모두제공한다.','',
 mdtable(['ID','도구','주실험n','추가n','정상n','서비스부분n','실패n','절전제외n','중앙값','최소','최대','모표준편차','표본표준편차'],[[r['id'],r['system'],r['main_attempt_n'],r['additional_n'],r['normal_n'],r['source_partial_n'],r['failed_n'],r['standby_excluded_n'],*[r['normal_pipeline_boundary_seconds'][k] for k in ['median','min','max','population_stddev','sample_stddev']]] for r in timing]),
 '',
 '## 가장 가까운 단계 후보 — 엄격한 동일 경계 비교 N/A','',
 'A dependency+SBOM은Python외부메타데이터해석이포함될수있고, B Syft는다른생태계/카탈로거/범위다. A보안분석은SBOM생성보다앞서므로단계순서도다르다. 아래값으로같은작업의속도비를계산하지않는다.','',
 mdtable(['ID','A dep+SBOM 중앙값','B Syft 중앙값','A OSV/NVD 조회 중앙값','A 조회/API 비율 중앙값'],[[r['id'],lookup[(r['id'],'bomerang')]['dependency_plus_SBOM_candidate_seconds']['median'],lookup[(r['id'],'syft-grype')]['dependency_plus_SBOM_candidate_seconds']['median'],lookup[(r['id'],'bomerang')]['stages'].get('vulnerability_queries',{}).get('median'),lookup[(r['id'],'bomerang')]['lookup_share_of_API']['median']] for r in rows]),
 '',
 '## 실패·부분 및 절전 원본 — 정상 통계와 분리','',
 mdtable(['ID','회차','원본상태','API초','worker초','정상제외사유'],[[r['id'],r['repeat'],r['status'],r['api_seconds'],r['worker_seconds'],r['timing_exclusion_reason'] or r['status']] for r in cases if r['system']=='bomerang' and (r['status']!='completed' or r['timing_exclusion_reason'])]),
 '',
 'M04정상3개는원래1·3회차및추가1회다. 짧은413/빈그래프/lock충돌시간을분석성능우위로해석하지않는다. 단계별분포·worker전체경계·처리조건은data/timing-statistics.json. stage security_pipeline은inclusive이므로query/normalize/matching/risk와합산하지않는다. DB업데이트/입력원본준비/브라우저렌더링시간은분리됐으며미측정단계는N/A다.']
 docs['TIMING-ANALYSIS.ko.md']='\n'.join(l)+'\n'
 # Reference technical review.
 l=['# Syft/Grype 참조 무결성 정밀 검토','',
 '검토는원본JSON, CycloneDX, Grype출력의정적대조다. 도구를재실행하거나SBOM을고치지않았다. 공식스키마검증과그래프참조무결성은서로다른검사다.','',
 mdtable(['ID','회차','실제미정의ref','CDX에target존재','Syft원본artifact존재','raw관계수','스키마','참조무결성','Grype완료'],[[r['id'],r['repeat'],r['reference'],r['reference_defined'],r['raw_artifact_exact_target_present'],r['raw_relationship_n'],'통과','실패','완료'] for r in refs]),
 '',
 'J02/M01/M02각3회에서동일ref가반복된다. 원본artifactRelationships의dependency-of관계는해당ID를endpoint로갖지만artifact목록에그ID가없다. 이는관측사실이다. 원래프로젝트root/가상노드의표현의도, 대상정체성과변환구현의원인까지확인하지않았으므로Syft자체결함으로단정하지않는다.',
 '패키지계수는실제Syft artifacts/정규화행에서계산하므로존재하지않는dependency node를더하지않았다. 이규칙에서참조문제자체로기존패키지집계수는바뀌지않는다. 그러나실제패키지정답과비교한미탐정도는알수없다. 간선/관계평가에는제한으로작용하므로정확도는N/A다.',
 'Grype는63개파일전체가아니라각생성된SBOM을실제로받은별도CLI로그와결과를보존한다. 세입력의본실험9회모두완료했다. 빠진target identity의직접match는관찰되지않지만그정체성/영향버전독립 정답이없어취약점영향없음으로해석하지않는다. 반사실수정SBOM실행을하지않았으므로검출차이영향크기는N/A다.',
 '추가필요근거: target프로젝트/가상노드정체성, 공식포맷/카탈로거root처리의도와버전별확인, 독립컴포넌트목록·간선정답, 해당패키지의실제취약점정답. 현재도구/조건의관측기술한계로보고한다.',
 'data/syft-reference-review.json에각회차원본node와계수근거를제공한다. 미정의ref를제거하거나보정한결과로바꾸지않았다.','',
 '## 추가 관찰: Gradle lock 주석 패키지 후보','',
 'M04의java-gradle-lockfile-cataloger가 # To regenerate this file, run: ./gradlew dependencies --write-locks 주석을이름/버전처럼관찰한레코드가있다. 원문줄·PURL·카탈로거를 data/syft-additional-observations.json에연결했다. 이번집계에서삭제하지않고후보오탐으로검토대기한다. 이사례만으로전체Precision을계산하지않는다.']
 docs['SYFT-REFERENCE-REVIEW.ko.md']='\n'.join(l)+'\n'
 # Vulnerability handoff.
 docs['VULNERABILITY-HANDOFF.ko.md']="""# 취약점 분석 담당자 전달

모든 최종 판정은 담당 팀원과 합의한다. 독립 취약점 정답이 없어 CVE Precision/Recall/F1은 N/A다. 원본을 재분석하거나 정책을 바꾸지 않았다.

|자료|EXPERIMENT_BASE 기준 위치|
|---|---|
|121회 실제 생성 파일·해시·실패 상태|data/source-index.json (본 analysis 폴더)|
|BOMerang 원본 그래프/SBOM|runs/full-system-01/<ID>/rep-N/bomerang/graph.json, sbom.json|
|OSV/NVD raw scan·정규화·매칭·위험도|동 폴더 analysis/{scan,normalized,matched,priority}.json|
|HTTP 공개 조회 원문·실패·시각|동 폴더 http-responses/*.json 및 body, events.jsonl|
|Syft 원본 JSON/CDX|runs/full-system-01/<ID>/rep-N/syft-grype/{syft,syft.cdx}.json|
|Grype 원본·DB·명령·stderr|동 폴더 grype.json, outcome.json, *.command.json, *.stderr|
|M04 추가 정상 표본|runs/M04-clean-replacement-01/attempt-01/bomerang/|
|패키지 생태계·정규화이름·버전·PURL·layer·활성·버전상태|private/packages.all-121.jsonl (analysis 폴더)|
|패키지별 조회성공/실패/생략·시각·이유|private/package-lookups.all-121.jsonl|
|취약점 ID·별칭·영향범위·우선순위·버전근거|private/vulnerabilities.all-121.jsonl|
|공통범위 match행과 고유 package/version/advisory 집계|data/vulnerability-quantities.json|
|환경·그룹·프로파일|reports/environment.private.json 및 기존 protocol/각 outcome|
|독립 선언 정답과 한계|inputs/frozen/ground-truth/<ID>.json ; data/independent-truth-current.json|

없는 원본 파일은 생성 완료로 취급하지 않는다. API 실패에서 lookup 0은 검사 완료가 아니며 원본 오류/중간산출물을 사용한다. Grype match 부재는 패키지별 조회 성공/안전함을 뜻하지 않는다. Grype 개별 패키지 negative-query status는 원본에서 제공되지 않으면 unknown/unreported다.

확정·추정·미확정은 frozen version_status를 유지했다. 특히 Syft inferred를 검증 없이 confirmed로 승격하지 않는다. PURL에 버전이 있어도 미확정 placeholder일 수 있다. 활성·비활성·unknown은 원본 근거를 유지하며 Syft 미보고 상태는 unknown이다. BOMerang scan의 lookup_status/security_assessment_status/NVD enrichment와 원문 HTTP를 함께 읽는다.

추가 취약점 정답: 생태계·패키지·독립 확정 버전별 영향/비영향 판정, 영향 버전 범위, CVE/GHSA/PYSEC 등 별칭 맵, 데이터베이스 snapshot·조회 시점, false-positive/false-negative의 전문가 근거, 환경별 활성 여부·VEX/대응 여부. OSV/NVD와 Grype의 서로 다른 DB/시점을 같다고 가정하지 않는다.

합의 사항: advisory/CVE alias 병합·다대다·중복 키, package+version+ID와 CVE global count 구분, 불확정 버전 후보 처리, runtime applicability와 활성 상태, timeout/lookup skipped 평가 제외 규칙, DB 시점, CVE 정확도 판정/검증 표본. 최종 정확도는 본 자료만으로 확정하지 않는다.

로컬 JSONL과 raw 원본은 비공개 전달용이다. raw에는 원래 절대 경로가 있을 수 있다. private/raw-transfer-manifest.json으로 결과 JSON만 선택해 내부 접근제어 저장소에 전달하고 SHA-256 확인한다. 백업·전체 외부 소스·입력 ZIP·캐시·가상환경·AWS 설정은 전달 대상에 포함하지 않는다.
"""
 # README and share plan.
 docs['README.md']="""# 전체 시스템 결과 정밀 분석 자료

시작: [최종 정밀 분석](FINAL-ANALYSIS.ko.md). 표의 기계 판독본은 data/repository-comparison.json, 각121회 원본값은 data/execution-cases-121.json이다.

- 원인: CAUSE-ANALYSIS.ko.md
- 시간: TIMING-ANALYSIS.ko.md
- 정답·제한 지표: GROUND-TRUTH-REVIEW.ko.md
- 참조 문제: SYFT-REFERENCE-REVIEW.ko.md
- 취약점 담당자: VULNERABILITY-HANDOFF.ko.md
- 보고서용 벡터 그래프: figures/ (8 SVG)
- 로컬 열람용 정렬/필터 표: dashboard.html
- 원본 보존 검증: private/preservation-check.json
- 공유 선별본: github-share/
- 재집계기: scripts/analyze.py, scripts/report.py (기존 측정 JSON만 읽음)

이 분석은 full-system-01의120단계와 M04 추가1회를 사용하며, 이전 파일럿/보조/제어 실험을121회로 섞지 않는다. 이전 검증의 Syft63개/BSBOM43개는 파일럿·보조를 포함한 검증 수이며 본실험 표본 수와 다르다.

기존 결과·정책·입력·CHECKPOINT는 수정하지 않았다. 분석 자체의 진행 상태는 ANALYSIS-CHECKPOINT.json에 저장했다. 기존 실험 환경은 그대로 두고 그래프 도구는 새 분석 폴더 .plot-deps에만 분리했다. 그래프는 수치 기반 SVG이며 생성형 이미지나 화면 캡처가 아니다.

재집계는 새 out 디렉터리를 지정한다. 원래 측정기는 실행하지 않는다:
    python -B scripts/analyze.py --base <EXPERIMENT_BASE> --out <NEW_ANALYSIS_DIRECTORY_UNDER_BASE_ANALYSIS>
    python -B scripts/report.py --base <EXPERIMENT_BASE> --out <SAME_NEW_ANALYSIS_DIRECTORY>
report.py는 로컬 Matplotlib/numpy가 필요하다. 예제 목적이며 완료된 out이나 원본 run에 쓰지 않는다. 버전/의존성은 data/plotting-environment.json을 참고한다.

현재 GitHub commit/push/main 병합 및 AWS 수정·원본 업로드는 없다.
"""
 docs['GITHUB-SHARING-PLAN.ko.md']="""# GitHub 공유 준비

기존 준비 브랜치: experiment/syft-final-preparation.
사용자 제공 준비 커밋: f10dfd69ec93fd39e1bce022a250831edfa3b89e.
Python 동결 기준: 2d5aee09ea464931b02fdcf344d3c68eac68682b.
실행 기준은 별도 AWS 통합 백업 SHA-256 2633abfa828d1845043ec58f7e6d0de948f94fd62677770df7297e235719f20d이며 Python/JDK 및 archived class 차이는 기존 환경 근거를 따른다.

예정 위치: experiments/syft-final/full-system-results-20261202/ 아래 github-share/ 내용만 검토 후 반영한다. 이번에는 기존 main 작업트리/브랜치를 변경하거나 commit/push/merge하지 않았다.

공유예정: README·분석 본문·원인·시간·정답·Syft 참조·취약점 인계·공유 계획 Markdown, dashboard.html, data의20개비교/121회집계/시간/참조/한정정답/입력해시/원본경로매핑 JSON, 패키지 차집합13개+N/A7개 JSON, 수치 기반 SVG8개, SHARE-MANIFEST와검토기록.

대용량 원본은 GitHub에 포함하지 않는다. private/raw-transfer-manifest.json의 결과 JSON·SBOM·HTTP/raw 로그 등 필요한 파일만 별도 팀 접근제어 저장소에 전달하는 방식을 우선한다. 파일별SHA256·byte크기·run/ID/회차를 함께 관리하고 source SHA와 익명화 사본 SHA를 구분한다. 공개용 사본을 만들 때는 원본을 그대로 보존하며 절대경로·이메일·인증정보를 제거한 별도 사본에만 public SHA를 부여한다. 모든 raw가 공개 적합하다고 보장하지 않는다. 이번에 외부 저장소/Release/웹서비스 업로드는 하지 않았다.

제외: 원본 통합 tar.gz, source/runtime, 전체 외부 저장소/입력ZIP/scoped, cache/env/.plot-deps, AWS·Nginx 설정, 원본 private JSONL, 원문 다운로드·개인 절대경로가 있는 raw. 공개 패키지에는 수치·식별자·portable provenance만 넣는다.

기존준비자료의과거미실행설명은과거기록으로보존한다. 새README에서 실제전체시스템결과를연결하며 기존parser-only결과를전체시스템결과로대체하지않는다. 모든공유/후속수정은별도승인단계다.
"""
 for name,text in docs.items():(out/name).write_text(text,encoding='utf-8')
 # Portable links to preparation commit.
 inputs=[]
 for r in rows:
  seal=read(base/'inputs/seals'/(r['id']+'.json'));inputs.append({'id':r['id'],'repository':r['repository'],'commit':r['commit'],'input_zip_sha256':seal['input_zip_sha256'],'upstream_archive_sha256':seal['upstream_archive_sha256'],'scope_sha256':seal['scope_sha256'],'scope_link':'https://github.com/ynam0327-afk/BOMerang/blob/f10dfd69ec93fd39e1bce022a250831edfa3b89e/experiments/syft-final/commands/scopes/'+r['id']+'.json'})
 put(out/'data/input-identity.json',inputs)
 put(out/'data/plotting-environment.json',{'matplotlib':matplotlib.__version__,'numpy':np.__version__,'SVG_figures':len(plots),'new_png_figures':0,'private_visual_review_png':1,'source_measurement_environment_changed':False})
 # Share copies, all outputs derived from existing public repo identifiers and numeric observations.
 for name in docs:shutil.copyfile(out/name,share/name)
 publicdata=['repository-comparison.json','execution-cases-121.json','failure-causes.json','timing-statistics.json','independent-truth-current.json','bounded-scope-metrics.json','syft-reference-review.json','syft-additional-observations.json','overview.json','figure-index.json','source-index.json','vulnerability-quantities.json','input-identity.json','plotting-environment.json','selected-pairs.json']
 for name in publicdata:shutil.copyfile(out/'data'/name,share/'data'/name)
 shutil.copytree(out/'data/package-differences',share/'data/package-differences',dirs_exist_ok=True)
 for p in fig.glob('*.svg'):shutil.copyfile(p,share/'figures'/p.name)
 # Self-contained local dashboard; no external scripts/fonts or network.
 data=json.dumps(rows,ensure_ascii=False).replace('<','\\u003c').replace('>','\\u003e')
 css="body{font-family:system-ui,Malgun Gothic,sans-serif;margin:24px;color:#17303d;background:#f5f7f9}h1{font-size:26px}section{background:white;padding:20px;margin:18px 0;border-radius:10px;overflow:auto}table{border-collapse:collapse;white-space:nowrap;font-size:12px;width:100%}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:right}th{background:#e9eef2;position:sticky;top:0;cursor:pointer}td:nth-child(2){text-align:left}.note{color:#5b6770;line-height:1.7}input,select{padding:8px}img{width:100%;max-width:1250px}.cards{display:flex;gap:20px;flex-wrap:wrap}.card{background:white;padding:18px;border-radius:10px}.status{font-weight:650}"
 body="""<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>BOMerang 결과 정밀 분석</title><style>"""+css+"""</style><h1>BOMerang 전체 시스템 비교실험</h1><p class="note">기존120단계+M04추가1회 정적분석 · 새 실험0 · 전체 정확도/누락률 N/A · 2026-12-02 KST</p><div class="cards"><div class="card">BOMerang <b>성공8 · 부분5 · 실패7</b></div><div class="card">Syft·Grype <b>20개 실행완료 · 3개 참조경고</b></div><div class="card">M04 정상n=3 · 중앙값<b>200.864초</b></div></div><section><h2>20개 종합 비교</h2><input id="q" placeholder="저장소/ID 검색"><select id="type"><option value="">모든 유형</option><option>Python</option><option>Java</option><option>Java+Python</option></select><select id="state"><option value="">모든 A 상태</option><option value="success">성공</option><option value="partial_success">부분 성공</option><option value="failure">실패</option></select><p class="note">헤더 클릭 정렬. 이름수는Maven/PyPI 고유키. 실패N/A를0으로바꾸지않음. API·CLI경계가달라속도우열이아님. M03 대표2회차외 취약점범위7–91은원본차이보존.</p><table id="t"></table></section><section><h2>범위와 해석</h2><p class="note">HTTPX root requirements 선언15이름/16pin에만두도구 P/R/F1=100%, 누락률0%. Requests정적직접4이름은양쪽0/4(제한범위Recall0/누락100%). 전체 프로젝트·CVE정확도는N/A. A graph와전체 관찰층·B rawartifact생태계를분리한다.</p><p><a href="FINAL-ANALYSIS.ko.md">최종 분석</a> · <a href="TIMING-ANALYSIS.ko.md">시간</a> · <a href="VULNERABILITY-HANDOFF.ko.md">취약점 담당자</a> · <a href="SYFT-REFERENCE-REVIEW.ko.md">참조 검토</a></p></section>"""
 for p in plots:body+='<section><h2>'+html.escape(p['title'])+'</h2><img src="'+p['file']+'" alt="'+html.escape(p['title'])+'"><p class="note">'+html.escape(p['caption'])+'</p></section>'
 script="""const rows=DATA;let sortKey='id',asc=true;const fields=[['id','ID'],['repository','저장소'],['type','유형'],['bomerang_state','A상태'],['bomerang_raw_graph_rows','A graph행'],['syft_raw_artifact_rows_all_ecosystems','B raw전체행'],['bomerang_common_name_count','A 공통 생태계이름'],['syft_common_name_count','B 공통 생태계이름'],['common_name_count','공통'],['bomerang_only_name_count','A만'],['syft_only_name_count','B만'],['nonempty_version_text_matches','버전문자열일치'],['A_normal_API_median','A API중앙값초'],['B_normal_CLI_pipeline_median','B CLI합중앙값초']];const labels={success:'성공',partial_success:'부분 성공',failure:'실패'};function render(){const t=document.querySelector('#t');t.replaceChildren();const head=t.createTHead().insertRow();for(const [k,n]of fields){const h=document.createElement('th');h.textContent=n;h.onclick=()=>{asc=sortKey===k?!asc:true;sortKey=k;render()};head.append(h)}const body=t.createTBody();const q=document.querySelector('#q').value.toLowerCase(),type=document.querySelector('#type').value,state=document.querySelector('#state').value;const selected=rows.filter(r=>(r.id+' '+r.repository).toLowerCase().includes(q)&&(!type||r.type===type)&&(!state||r.bomerang_state===state)).sort((a,b)=>{let x=a[sortKey],y=b[sortKey];if(x===null)return 1;if(y===null)return -1;return(typeof x==='number'?x-y:String(x).localeCompare(String(y)))*(asc?1:-1)});for(const r of selected){const tr=body.insertRow();for(const[k]of fields){const td=tr.insertCell();const v=r[k];td.textContent=v===null?'N/A':k==='bomerang_state'?labels[v]:typeof v==='number'&&!Number.isInteger(v)?v.toFixed(3):String(v);if(k==='bomerang_state')td.className='status'}}}for(const id of ['q','type','state'])document.getElementById(id).addEventListener('input',render);render();""".replace('DATA',data,1)
 dashboard=body+'<script>'+script+'</script></html>';(out/'dashboard.html').write_text(dashboard,encoding='utf-8');(share/'dashboard.html').write_text(dashboard,encoding='utf-8')
 # Share README points only to files actually included.
 s=(share/'README.md').read_text(encoding='utf-8');s=s[:s.index('- 로컬 열람용')]+"""- 대화형 로컬 표: dashboard.html
- 기계 판독 표와출처: data/
- 공개용후보목록: SHARE-MANIFEST.json
- 전달계획: GITHUB-SHARING-PLAN.ko.md

준비자료 연결: [기존준비커밋 README](https://github.com/ynam0327-afk/BOMerang/blob/f10dfd69ec93fd39e1bce022a250831edfa3b89e/experiments/syft-final/README.md).
실험은 AWS 통합본 기준의로컬 전체파이프라인이며과거parser-only파일럿과구분한다. 모든원본은각상대run 경로와SHA256으로연결했다. 원본파일은이공유패키지에없다. raw 입력이필요하면팀내접근제어공유로별도전달한다.

커밋·push·main병합과외부업로드는아직수행하지않았다. 공개문서에서private파일을참조하는부분은내부담당자가별도로받는자료의위치안내이며공개패키지에포함되었다는주장이아니다.
"""
 (share/'README.md').write_text(s,encoding='utf-8')
 # Paths/PII/credential screening of only whitelisted publication candidates.
 findings=[]
 patterns={'local_home':r'(?i)(?:[A-Z]:[\\/]+Users[\\/]+|/home/|/Users/)','email':r'(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}','credential':r'(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{25,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'}
 for p in share.rglob('*'):
  if p.is_file():
   text=p.read_text(encoding='utf-8')
   for label,pat in patterns.items():
    matches=list(re.finditer(pat,text))
    if matches:findings.append({'path':p.relative_to(share).as_posix(),'type':label,'match_count':len(matches)})
 put(out/'private/publication-screen.json',{'candidate_files':sum(p.is_file() for p in share.rglob('*')),'findings':findings,'raw_not_public':True,'review_is_not_a_guarantee_against_all_PII':True})
 if findings:raise RuntimeError('Publication candidates require path/privacy review: '+str(findings))
 manifest=[{'path':p.relative_to(share).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size,'provenance':'derived from sealed existing measurements; source mapping in data/source-index.json'} for p in sorted(share.rglob('*')) if p.is_file() and p.name!='SHARE-MANIFEST.json']
 put(share/'SHARE-MANIFEST.json',manifest)
 put(out/'data/share-summary.json',{'candidate_files':len(manifest)+1,'total_bytes':sum(r['bytes'] for r in manifest),'largest_files':sorted(manifest,key=lambda r:r['bytes'],reverse=True)[:5],'privacy_findings':0,'GitHub_commit_push_merge':False})
 put(out/'ANALYSIS-CHECKPOINT.json',{'phase':'analysis, reports, charts and share candidates complete; final audit pending','preserved_measurements':121,'new_measurements':0,'figures':len(plots)})
 print(json.dumps({'report':str(out/'FINAL-ANALYSIS.ko.md'),'figures':len(plots),'share_files':len(manifest)+1,'share_bytes':sum(r['bytes'] for r in manifest)},ensure_ascii=True),flush=True)
if __name__=='__main__':main()
