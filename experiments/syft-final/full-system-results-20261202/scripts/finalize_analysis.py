from pathlib import Path
import argparse,collections,datetime,hashlib,json,re,shutil,statistics
TZ=datetime.timezone(datetime.timedelta(hours=9))
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def put(p,d):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def stats(xs):return {'n':len(xs),'median':statistics.median(xs) if xs else None,'min':min(xs) if xs else None,'max':max(xs) if xs else None,'population_stddev':statistics.pstdev(xs) if xs else None}
def table(head,rows):
 def fmt(x):return 'N/A' if x is None else f'{x:.3f}' if isinstance(x,float) else str(x).replace('|','/')
 return '\n'.join(['|'+'|'.join(head)+'|','|'+'|'.join(['---']*len(head))+'|']+['|'+'|'.join(fmt(x) for x in r)+'|' for r in rows])
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--base',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();base=a.base.resolve();out=a.out.resolve();share=out/'github-share'
 if not out.is_relative_to(base/'analysis'):raise RuntimeError('Invalid output location')
 rows=read(out/'data/repository-comparison.json');cases=read(out/'data/execution-cases-121.json');timing=read(out/'data/timing-statistics.json')
 lang=[]
 for typ in ['Python','Java','Java+Python']:
  rs=[r for r in rows if r['type']==typ];paired=[r for r in rs if r['common_name_count'] is not None]
  lang.append({'type':typ,'repository_n':len(rs),'A_states':dict(collections.Counter(r['bomerang_state'] for r in rs)),'B_process_completed':len(rs),'B_reference_flag_n':sum(r['syft_reference_warning'] for r in rs),'paired_output_n':len(paired),'paired_A_graph_name_sum':sum(r['bomerang_common_name_count'] for r in paired),'paired_B_artifact_name_sum':sum(r['syft_common_name_count'] for r in paired),'paired_common_name_sum':sum(r['common_name_count'] for r in paired),'unit':'sum of per-repository ecosystem/name counts, not global union or accuracy'})
 put(out/'data/language-summary.json',lang)
 http=[]
 for c in cases:
  if c['system']!='bomerang':continue
  hosts={}
  for p in (base/c['case']/'http-responses').glob('*.json'):
   h=read(p);k=h.get('host','unknown');r=hosts.setdefault(k,{'request_n':0,'observed_call_wall_seconds_sum':0.0,'error_n':0,'status_counts':{}});r['request_n']+=1;r['observed_call_wall_seconds_sum']+=h.get('seconds',0);r['error_n']+=bool(h.get('error_type') or (isinstance(h.get('status'),int) and h['status']>=400));st=str(h.get('status') or h.get('error_type') or 'unknown');r['status_counts'][st]=r['status_counts'].get(st,0)+1
  http.append({'id':c['id'],'repeat':c['repeat'],'case':c['case'],'status':c['status'],'normal_timing_eligible':c['normal_timing_eligible'],'api_seconds':c['api_seconds'],'security_query_inclusive_seconds':c['stage_seconds'].get('vulnerability_queries'),'hosts':hosts,'interpretation':'sum of observed completed HTTP calls; not whole engine duration; client throttle/scheduling and unfinished requests are not fully included'})
 put(out/'data/http-time-breakdown.json',http)
 transport=[]
 for r in rows:
  hs=[h for h in http if h['id']==r['id'] and h['normal_timing_eligible']]
  transport.append({'id':r['id'],'normal_n':len(hs),'OSV_http_call_seconds_sum':stats([h['hosts'].get('api.osv.dev',{}).get('observed_call_wall_seconds_sum',0) for h in hs]),'NVD_http_call_seconds_sum':stats([h['hosts'].get('services.nvd.nist.gov',{}).get('observed_call_wall_seconds_sum',0) for h in hs]),'PyPI_http_call_seconds_sum':stats([h['hosts'].get('pypi.org',{}).get('observed_call_wall_seconds_sum',0) for h in hs])})
 put(out/'data/http-transport-statistics.json',transport)
 extra=['','## 외부 조회 시간의 분해 — 관측된 HTTP 호출 합','',
 '아래는 정상 표본에서 호스트별로 관측한 HTTP 호출 wall time 합의 중앙값이다. OSV/NVD 엔진 전체 시간이 아니다. NVD의 익명 클라이언트 간격 대기, 스케줄링, 실패 후 처리와 미완료 요청은 HTTP 합에서 빠질 수 있다. query inclusive 단계와 중복 합산하거나 차이를 모두 NVD 대기로 단정하지 않는다. API가 차단된 입력은 N/A다.','',
 table(['ID','정상n','OSV HTTP합 중앙값초','NVD HTTP합 중앙값초','PyPI HTTP합 중앙값초'],[[r['id'],r['normal_n'],r['OSV_http_call_seconds_sum']['median'],r['NVD_http_call_seconds_sum']['median'],r['PyPI_http_call_seconds_sum']['median']] for r in transport]),
 '',
 'data/http-time-breakdown.json에 정상·부분·실패·M04 절전 원본을 모두 보존했다. 요청의 실제 경과시간은 원본 metadata의 seconds이며 새로운 측정이 아니다. NVD timeout과 부분 완료를 성공0개로 치환하지 않는다.']
 for root in [out,share]:
  p=root/'TIMING-ANALYSIS.ko.md';p.write_text(p.read_text(encoding='utf-8')+'\n'.join(extra)+'\n',encoding='utf-8')
 # Parent launcher pointers are vital for exact command/exit/wall provenance.
 index=read(out/'data/source-index.json');raw=read(out/'private/raw-transfer-manifest.json');seen={r['path'] for r in raw}
 for c in index:
  folder=base/next(x['case'] for x in cases if x['id']==c['id'] and x['repeat']==c['repeat'] and x['system']==c['system']);prefix=folder.parent/(c['system']+'.launcher') if isinstance(c['repeat'],int) else folder.parent/'launcher'
  for suffix in ['.json','.stdout','.stderr']:
   p=Path(str(prefix)+suffix)
   if p.is_file():
    ent={'path':p.relative_to(base).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size};c['original_files']['parent_launcher'+suffix]=ent
    if ent['path'] not in seen:raw.append(ent|{'sharing_status':'candidate only; review/redact absolute paths and PII before transfer'});seen.add(ent['path'])
 put(out/'data/source-index.json',index);put(out/'private/raw-transfer-manifest.json',raw)
 summary=['# 최종 정량 분석 요약','',
 '기존 120단계와 M04 추가 1회만 분석했다. 추가 본실험, 기존 정상 측정 재실행, BOMerang 코드·취약점 정책 변경은 없었다. 상세 수치와 실제 패키지 차집합은 FINAL-ANALYSIS.ko.md 및 data/에서 확인한다.','',
 '|구분|결과|','|---|---|',
 '|BOMerang 저장소 판정|성공 8 / 부분 성공 5 / 실패 7|',
 '|BOMerang 본실험 60회 판정|성공 26 / 부분 성공 12 / 실패 22|',
 '|Syft·Grype|20개·60회 프로세스 완료. 3개 저장소의 9회 SBOM에 참조 무결성 경고|',
 '|독립 전체 정답|0/20. 전체 Precision·Recall·F1·누락률·CVE 정확도 N/A|',
 '|HTTPX 제한 평가|requirements.txt의 명명된 선언 15이름·16버전키에만 양쪽 P/R/F1=100%, 누락률 0%|',
 '|Requests 제한 평가|setup.py의 독립 정적 직접 선언 4이름에만 양쪽 0/4, Recall 0%, 누락률 100%. Precision/F1 N/A|',
 '|M04 정상 통계|기존 정상 2회+추가1회, n=3. API 중앙값200.864초, min198.560/max210.155, 모표준편차5.012초|',
 '|원본 보존|결과13,367파일·scoped입력75,735파일 해시 오류0|','',
 '## 언어 유형별 결과','',
 table(['유형','전체저장소','A성공','A부분','A실패','양쪽비교가능','비교가능 A이름합','비교가능 B이름합','공통이름합'],[[r['type'],r['repository_n'],r['A_states'].get('success',0),r['A_states'].get('partial_success',0),r['A_states'].get('failure',0),r['paired_output_n'],r['paired_A_graph_name_sum'],r['paired_B_artifact_name_sum'],r['paired_common_name_sum']] for r in lang]),
 '',
 '양쪽 관찰 집합을 비교할 수 있는 13개에서 Maven/PyPI 이름 합은 A 800/B 981이다. 서로 다른 저장소의 동일 패키지를 별도 계수한 값이며, 전체 20개 정확도나 전역 고유 패키지 수가 아니다. API 제한 7개를 A의 누락으로 처리하지 않았다.',
 '',
 '## 해석에서 반드시 지킬 사항','',
 '- HTTP200/CLI exit0와 분석 범위·산출물 품질은 다르다. Requests·Pipenv·Retrofit은 부분 분석으로 유지했다.',
 '- Pipenv는 활성 graph0이지만 Lock 관찰85행을 보존한다. graph와 전체 관찰 층을 분리한다.',
 '- API 제한7개, 버전 미확정8개, OSV 부분 실패1개, NVD timeout2개 저장소 등 복수 원인을 기록했다. backend600초 timeout은 모듈 import 결함과 구분한다.',
 '- Syft의 미정의 ref는 정확한 target의 존재와 원본 관계를 검토했다. 원인·Grype 영향이 확정되지 않아 도구 자체 결함이나 취약점 누락으로 단정하지 않는다.',
 '- 빈 graph/Lock충돌/413의 짧은 시간은 성능 우위가 아니다. 정상 API·CLI 경계와 온라인 OSV/NVD·고정 warm Grype DB의 조건이 다르다.',
 '- 정상 표본에서 조회시간/API 비율 중앙값은 Flask97.9%, Poetry97.4%, M04 71.3%다. HTTP 호출 합과 클라이언트 대기를 포함한 엔진 시간을 구분했다.',
 '- M04 절전 2회차 원본 API10,278.678초와 결과는 보존하고 정상 통계에서만 제외했다.',
 '',
 '## 고정 환경 및 근거','',
 '실행 기준 AWS 백업 SHA256은 2633abfa828d1845043ec58f7e6d0de948f94fd62677770df7297e235719f20d다. 실제 FastAPI/backend 경로를 사용한 과거 측정이다. 로컬 Python3.14.3/JDK25와 백업 서버 Python3.12.3/JDK17의 차이를 보존했고 Syft1.55.0/Grype0.121.3은 같은 호스트에서 실행됐다. resolve_maven=false, 익명 온라인 OSV/NVD, 격리 Grype DB warm/auto-update=false 조건이다. DB built2026-12-01T06:28:10Z/schema v6.1.10과 조회 시각은 원본에 있다.',
 '',
 '## 주요 자료','',
 '- FINAL-ANALYSIS.ko.md: 20개 저장소 종합표·고정 SHA·패키지/취약점/시간·SVG8개',
 '- dashboard.html: 검색·유형/상태 필터·정렬 가능한 로컬 표와 그래프',
 '- CAUSE-ANALYSIS.ko.md / SYFT-REFERENCE-REVIEW.ko.md: 원인·기술적 한계와 근거',
 '- GROUND-TRUTH-REVIEW.ko.md: 저장소별 평가 불가 이유·추가 정답·제한 지표',
 '- TIMING-ANALYSIS.ko.md: 표본 수·중앙값/min/max/표준편차·조회 시간·실패 원본',
 '- VULNERABILITY-HANDOFF.ko.md: 담당자 전달 위치·ID/별칭·버전/활성/조회 상태·추가 정답',
 '- SHARE-FILES.md 및 github-share/SHARE-MANIFEST.json: 공유 후보 목록·크기·SHA',
 '',
 '현재 자료는 GitHub 공유 후보 준비 단계다. 인증정보·개인 경로·전체 외부 소스·원본 백업·캐시는 선별 패키지에서 제외했다. 대용량 원본은 약2GB의 조건부 수집 목록만 만들었으며, 개인정보·경로 검토 전 실제 공유나 업로드를 하지 않는다. commit/push/main 병합과 AWS 변경은 수행하지 않았다.']
 for root in [out,share]:(root/'RESULTS-SUMMARY.ko.md').write_text('\n'.join(summary)+'\n',encoding='utf-8')
 for root in [out,share]:
  p=root/'README.md';text=p.read_text(encoding='utf-8');text=text.replace('시작: [최종 정밀 분석]','시작: [핵심 정량 요약](RESULTS-SUMMARY.ko.md) · [최종 정밀 분석]');text+='\n검증: 수치/보존141개 통과, 로컬 HTML 검색·필터·정렬·N/A 처리와SVG8개 로딩 확인. 후처리 화면 검증이며 운영 BOMerang 서비스 검증이 아니다.\n';p.write_text(text,encoding='utf-8')
 for name in ['language-summary.json','http-time-breakdown.json','http-transport-statistics.json','source-index.json','browser-review.json','final-audit-summary.json']:shutil.copyfile(out/'data'/name,share/'data'/name)
 # Save portable analysis-only finalizer too.
 (share/'scripts/finalize_analysis.py').write_text(Path(__file__).read_text(encoding='utf-8'),encoding='utf-8')
 names=sorted(p.relative_to(share).as_posix() for p in share.rglob('*') if p.is_file())
 text='# GitHub 공유 예정 파일\n\n공유 후보는 아래 파일과 SHARE-MANIFEST.json으로 구성한다. 실제 commit/push/main 병합은 하지 않았다. 모든 raw 원본·외부 소스·입력 ZIP·cache/env/.plot-deps·서버 설정은 제외했다.\n\n'+table(['파일'],[[n] for n in names if n!='SHARE-MANIFEST.json'])+'\n\n최종 파일별 byte·SHA256은 SHARE-MANIFEST.json을 기준으로 한다. 이 목록 문서 자체와 manifest는 자기참조 SHA를 만들지 않으며, 별도 분석 산출물의 ANALYSIS-SHA256.json이 manifest를 검증한다.\n'
 for root in [out,share]:(root/'SHARE-FILES.md').write_text(text,encoding='utf-8')
 # Final post-build privacy and original-reference checks.
 bad=[]
 for p in share.rglob('*'):
  if not p.is_file():continue
  s=p.read_text(encoding='utf-8')
  if re.search(r'(?i)[A-Z]:[\\/]+Users[\\/]+[A-Za-z0-9_. -]+[\\/]|/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/',s):bad.append(p.relative_to(share).as_posix())
  if re.search(r'(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}',s):bad.append(p.relative_to(share).as_posix())
 protected=read(out/'private/preservation-before.json');changed=[r['path'] for r in protected if sha(base/r['path'])!=r['sha256']]
 if bad or changed:raise RuntimeError('Final privacy/preservation issue '+str(bad+changed))
 browser=read(out/'data/browser-review.json');audit=read(out/'data/final-audit-summary.json');assert browser['passed'] and audit['check_failures']==0
 manifest=[{'path':p.relative_to(share).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(share.rglob('*')) if p.is_file() and p.name!='SHARE-MANIFEST.json']
 put(share/'SHARE-MANIFEST.json',manifest)
 state={'state':'complete','generated_kst':datetime.datetime.now(TZ).isoformat(),'existing_measurements_preserved':121,'new_measurements':0,'original_reference_changes':changed,'artifact_files_verified':13367,'scoped_input_files_verified':75735,'quantitative_checks_passed':141,'browser_interaction_checks_passed':True,'standalone_SVG_figures':8,'visual_review_done':True,'public_candidate_files':len(manifest)+1,'public_candidate_bytes':sum(p.stat().st_size for p in share.rglob('*') if p.is_file()),'public_privacy_findings':bad,'GitHub_commit_push_merge':False,'AWS_changed':False,'required_work_remaining':[],'findings_left_unmodified':['setup.py discovery/Gradle alias coverage','Lock selection and unresolved version conditions','API caps and external failures','Syft reference identities and comment-like package candidate']}
 put(out/'ANALYSIS-CHECKPOINT.json',state)
 put(out/'data/finalization.json',state)
 (out/'CHECKPOINT.md').write_text('# 결과 정밀 분석 완료\n\n'+json.dumps(state,ensure_ascii=False,indent=2)+'\n\n기존121회와원본입력·출력은보존했다. 이체크포인트는새분석에만해당하며기존실험의CHECKPOINT는수정하지않았다. 새실험재개명령은없다. 분석의재현은README와scripts를사용하고새출력디렉터리를지정한다.\n',encoding='utf-8')
 put(out/'data/share-summary.json',{'candidate_files':state['public_candidate_files'],'total_bytes_including_manifest':state['public_candidate_bytes'],'privacy_findings':0,'actual_external_uploads':0,'git_commit_push_merge':False})
 hashes=[{'path':p.relative_to(out).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for root in ['data','figures','scripts','github-share'] for p in sorted((out/root).rglob('*')) if p.is_file()]
 hashes += [{'path':p.relative_to(out).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(out.glob('*.md'))]
 put(out/'ANALYSIS-SHA256.json',hashes)
 print(json.dumps(state,ensure_ascii=True),flush=True)
if __name__=='__main__':main()
