# BOMerang 전체 시스템 비교실험 정밀 분석

분석 기준일: 2026-12-02 (Asia/Seoul). 기존 full-system-01 120단계와 M04-clean-replacement-01 추가1회만 분석했다. 새 본실험·파서·취약점·위험도·기존 평가 정책 변경은 0건이다. 분석 산출물은 기존 결과와 별도의 analysis/final-results-01에 저장했다.

## 핵심 결과

- BOMerang 저장소 기준 성공8·부분 성공5·실패7, 본실험60회 기준 성공26·부분12·실패22다. 추가M04정상1회는 별도 표본으로만 사용했다.
- Syft·Grype20개/60회 프로세스 완료. J02/M01/M02의9개 SBOM은 공식 스키마 통과와 별개로 미정의dependency ref가 반복된다.
- 전체 프로젝트/설치환경/전이 의존성 독립 완전 정답은0/20이므로  전체 Precision/Recall/F1/누락률 및 CVE 정확도는N/A다.
- HTTPX root requirements.txt의 폐쇄된 이름15개·이름/버전16개 선언 추출은 양쪽 P/R/F1=1.000, 누락률0.000이다. Requests의 정적 직접선언4개 이름은 양쪽0/4이며 해당범위 Recall0/누락률1.000이다. 프로젝트 전체 지표로 확장하지 않는다.
- 정상M04 API값은210.155,200.864,198.560초. 절전 영향2회차 API10,278.678초는 원본 보존 후 정상 통계에서만 제외했다.

## 집계 단위와 표본 선택

공통 범위는 Maven/PyPI다. 이름 기준은 (생태계, 기존 정규화 이름)이며 PyPI는PEP503, Maven은case보존 group:artifact를 유지한다. bare name 일치는보조수치다. 버전 기준은기존 (생태계,이름,resolved_version) 키 집계와 비어 있지 않은 버전 문자열, A confirmed 버전 문자열의B보고값 일치를 구분한다. null/placeholder 일치나B의inferred 상태를 확정 버전 정확도로 바꾸지 않는다.
원본Agraph행수와 B모든생태계artifact행수는 중복·범위가달라 직접적인 정확도 비교대상이 아니다. 공통 생태계의 unique 이름을 기본 비교하고, Agraph/lock_observation/declaration을 합친 전체 관찰 이름수도 별도 제공한다. P05는graph0이지만lock관찰85행이 있다.
대표 쌍은 A정규화 출력이 존재하는 가장 이른회차와 같은 B회차다. M03만2회차이며 서비스부분실패를표시한다. A결과가없는7개는B1회차만기록하고 교집합·차집합·A탐지수는N/A다. 모든121회 개별값은 data/execution-cases-121.json에 있다.

## 20개 종합 비교 — 공통 생태계 이름

|ID|저장소|유형|A상태|B실행/참조|Agraph행|B전체artifact행|A이름|B이름|공통|A만|B만|A전체 관찰이름|
|---|---|---|---|---|---|---|---|---|---|---|---|---|
|P01|pallets/flask|Python|성공|완료|7|100|7|80|7|0|73|80|
|P02|encode/httpx|Python|성공|완료|74|20|72|15|15|57|0|77|
|P03|psf/requests|Python|부분 성공|완료|0|13|0|1|0|0|1|0|
|P04|python-poetry/poetry|Python|성공|완료|42|101|42|77|42|0|35|77|
|P05|pypa/pipenv|Python|부분 성공|완료|0|25|0|8|0|0|8|95|
|J01|spring-projects/spring-petclinic|Java|성공|완료|43|31|22|24|22|0|2|22|
|J02|apache/commons-lang|Java|성공|완료/경고|7|22|7|8|7|0|1|7|
|J03|google/guava|Java|성공|완료|19|34|17|21|17|0|4|17|
|J04|square/retrofit|Java|부분 성공|완료|0|503|0|1|0|0|1|0|
|J05|spring-projects/spring-security|Java|실패|완료|N/A|37|N/A|1|N/A|N/A|N/A|N/A|
|M01|apache/flink|Java+Python|실패|완료/경고|N/A|535|N/A|348|N/A|N/A|N/A|N/A|
|M02|apache/beam|Java+Python|실패|완료/경고|N/A|5375|N/A|266|N/A|N/A|N/A|N/A|
|M03|GoogleCloudPlatform/microservices-demo|Java+Python|부분 성공|완료|153|882|123|119|118|5|1|123|
|M04|open-telemetry/opentelemetry-demo|Java+Python|성공|완료|294|2822|266|466|265|1|201|266|
|M05|apache/sedona|Java+Python|성공|완료|196|177|192|92|72|120|20|215|
|M06|apache/flink-statefun|Java+Python|부분 성공|완료|57|75|52|69|52|0|17|52|
|M07|apache/spark|Java+Python|실패|완료|N/A|456|N/A|279|N/A|N/A|N/A|N/A|
|M08|feast-dev/feast|Java+Python|실패|완료|N/A|4697|N/A|562|N/A|N/A|N/A|N/A|
|M09|datahub-project/datahub|Java+Python|실패|완료|N/A|27928|N/A|1637|N/A|N/A|N/A|N/A|
|M10|open-metadata/OpenMetadata|Java+Python|실패|완료|N/A|4292|N/A|786|N/A|N/A|N/A|N/A|

A만/B만 실제 패키지 목록과 공통 목록: data/package-differences/<ID>.json. API실패에서 B만을A누락으로계수하지 않았다.

## 버전·취약점·처리 시간

|ID|이름/버전키 일치(null포함)|비어있지않은 버전문자열 일치|A확정 버전 문자열 일치|A취약점행(회차범위)|B전체match행(대표)|A공통match행|B공통match행|A정상API중앙값초|B정상CLI단계합초|
|---|---|---|---|---|---|---|---|---|---|
|P01|7|7|7|4|69|4|67|29.446|3.542|
|P02|15|15|15|11|14|11|14|188.368|3.303|
|P03|0|0|0|0|0|0|0|0.540|3.539|
|P04|42|42|42|0|1|0|0|42.440|4.467|
|P05|0|0|0|0|2|0|0|2.612|6.299|
|J01|2|2|2|0|0|0|0|3.496|6.835|
|J02|2|2|2|0|0|0|0|4.823|6.725|
|J03|0|0|0|0|0|0|0|10.463|17.328|
|J04|0|0|0|0|71|0|0|30.523|31.639|
|J05|N/A|N/A|N/A|N/A|0|0|0|N/A|20.146|
|M01|N/A|N/A|N/A|N/A|17|0|11|N/A|58.557|
|M02|N/A|N/A|N/A|N/A|27|0|3|N/A|71.829|
|M03|132|132|132|7–91|256|7|165|N/A|5.112|
|M04|268|268|268|0|14|0|8|200.864|8.040|
|M05|27|27|27|3|16|3|16|99.190|6.709|
|M06|13|13|13|15|17|15|16|101.503|4.248|
|M07|N/A|N/A|N/A|N/A|14|0|14|N/A|10.828|
|M08|N/A|N/A|N/A|N/A|159|0|84|N/A|10.476|
|M09|N/A|N/A|N/A|N/A|989|0|621|N/A|77.584|
|M10|N/A|N/A|N/A|N/A|41|0|38|N/A|32.225|

취약점 행수는CVE고유개수/확정취약점개수와 다르다. 같은CVE가여러패키지에 있을수있다. 생태계·정규화이름·버전·원advisory ID의중복제거집계는 data/vulnerability-quantities.json, 별칭·버전근거는 담당자JSONL에 있다. M03의7–91행 차이는외부OSV/NVD성공률차이를포함하므로 대표7행을안전성으로해석하지 않는다.

## 고정 커밋과 입력

|ID|고정SHA|scope/input SHA근거|
|---|---|---|
|P01|2c1b30d0503cfb064f1cb252e6614a06915a362a|inputs/frozen/commands/scopes/P01.json ; inputs/seals/P01.json|
|P02|26d48e0634e6ee9cdc0533996db289ce4b430177|inputs/frozen/commands/scopes/P02.json ; inputs/seals/P02.json|
|P03|0e322af87745eff34caffe4df68456ebc20d9068|inputs/frozen/commands/scopes/P03.json ; inputs/seals/P03.json|
|P04|3cc663a738522c90dc2b50fcadc74e39ada4b73a|inputs/frozen/commands/scopes/P04.json ; inputs/seals/P04.json|
|P05|23a8219259c2915799fdf76da10a4c0ac75aed22|inputs/frozen/commands/scopes/P05.json ; inputs/seals/P05.json|
|J01|6b2ad3e46f086bcafdb102314a605e837f582e1e|inputs/frozen/commands/scopes/J01.json ; inputs/seals/J01.json|
|J02|c36653f6e2f547d8eff95f4a44ccc655caba6c5a|inputs/frozen/commands/scopes/J02.json ; inputs/seals/J02.json|
|J03|8430f19596cd4440de48e31d6c5f29f3966777ed|inputs/frozen/commands/scopes/J03.json ; inputs/seals/J03.json|
|J04|3e8c18a3aaf0fa3197fef7701cff9faa4e603056|inputs/frozen/commands/scopes/J04.json ; inputs/seals/J04.json|
|J05|187895ce347cb342820b9f9eccbd594baad970d2|inputs/frozen/commands/scopes/J05.json ; inputs/seals/J05.json|
|M01|bd85c7e3146d871ae498b5a73dbad88a871746ca|inputs/frozen/commands/scopes/M01.json ; inputs/seals/M01.json|
|M02|5307bd5e7625edec09ec91aed16a4085a9139847|inputs/frozen/commands/scopes/M02.json ; inputs/seals/M02.json|
|M03|c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712|inputs/frozen/commands/scopes/M03.json ; inputs/seals/M03.json|
|M04|eae3e8691a3349dee133b8754ec9a47868769e98|inputs/frozen/commands/scopes/M04.json ; inputs/seals/M04.json|
|M05|3f2cad799b8740305b418b47a825ae23c2bd01be|inputs/frozen/commands/scopes/M05.json ; inputs/seals/M05.json|
|M06|accd75ea0109845c4b4c0ddd74021147af1439d4|inputs/frozen/commands/scopes/M06.json ; inputs/seals/M06.json|
|M07|91cf8294f8a454b2356a2dbf215b74c6713edb81|inputs/frozen/commands/scopes/M07.json ; inputs/seals/M07.json|
|M08|031a3b5ea758b985cf2448d79004eab63c7c05fc|inputs/frozen/commands/scopes/M08.json ; inputs/seals/M08.json|
|M09|fa30337081cf4ad4a0bc3159c765f8de74a738e9|inputs/frozen/commands/scopes/M09.json ; inputs/seals/M09.json|
|M10|a547f11699f4ab7e66ea27b27647529a78a77a97|inputs/frozen/commands/scopes/M10.json ; inputs/seals/M10.json|

upstream/실제입력ZIP/범위SHA와파일별SHA는기존seal을그대로유지했다. 원본 결과13,367파일·scoped입력75,735파일 및참조문서323개 검증에서오류0건이다. private/preservation-check.json 및보호목록을확인한다.

## 실패·부분 성공·성공의 제한 분석

분류는복수원인을허용한다. API상한으로파서가실행되지않은7개는파서정확도분모에서제외한다. 실행 성공도 독립 정답검증/버전확정/모든보안 조회성공을보장하지않는다.

|ID|상태|확인된원인/제한|해석|
|---|---|---|---|
|P01|성공|현재기록에서확인된분류원인없음|원본진단과버전근거참조; 결함단정금지|
|P02|성공|버전 미확정|원본진단과버전근거참조; 결함단정금지|
|P03|부분 성공|Python 입력 발견|원본진단과버전근거참조; 결함단정금지|
|P04|성공|현재기록에서확인된분류원인없음|원본진단과버전근거참조; 결함단정금지|
|P05|부분 성공|Lock 충돌/선택|원본진단과버전근거참조; 결함단정금지|
|J01|성공|버전 미확정|원본진단과버전근거참조; 결함단정금지|
|J02|성공|버전 미확정|원본진단과버전근거참조; 결함단정금지|
|J03|성공|버전 미확정|원본진단과버전근거참조; 결함단정금지|
|J04|부분 성공|Java/Gradle 탐지 범위|원본진단과버전근거참조; 결함단정금지|
|J05|실패|API 입력 제한|API차단으로파서미평가|
|M01|실패|API 입력 제한|API차단으로파서미평가|
|M02|실패|API 입력 제한|API차단으로파서미평가|
|M03|부분 성공|버전 미확정, OSV 조회 실패, NVD timeout, 백엔드 600초 시간 예산, 모듈 간 버전/환경 충돌|원본진단과버전근거참조; 결함단정금지|
|M04|성공|버전 미확정, 모듈 간 버전/환경 충돌|원본진단과버전근거참조; 결함단정금지|
|M05|성공|버전 미확정, 모듈 간 버전/환경 충돌|원본진단과버전근거참조; 결함단정금지|
|M06|부분 성공|버전 미확정, NVD timeout|원본진단과버전근거참조; 결함단정금지|
|M07|실패|API 입력 제한|API차단으로파서미평가|
|M08|실패|API 입력 제한|API차단으로파서미평가|
|M09|실패|API 입력 제한|API차단으로파서미평가|
|M10|실패|API 입력 제한|API차단으로파서미평가|

세부근거: CAUSE-ANALYSIS.ko.md / data/failure-causes.json. API입력제한7, 버전미확정8, Java탐지범위1, Python입력발견1, Lock충돌1, OSV실패1, NVDtimeout2, 백엔드시간예산1, 모듈환경충돌3이다. 합계는20과일치할필요가없다. 외부PyPI메타데이터조회실패는현재저장기록에서확인0이며 이를모든외부조회가완전했다고주장하지않는다.

## 정량 정확도 산출 범위

- P02 bomerang: 완전히열거한root requirements.txt의이름 15 / 이름·버전 16; 이름 TP/FP/FN=15/0/0, 버전 TP/FP/FN=16/0/0. 이름및버전 Precision/Recall/F1=1.000,누락률0.000. editable자기프로젝트참조는제외하고비활성marker도선언관찰로포함했다.
- P02 syft: 완전히열거한root requirements.txt의이름 15 / 이름·버전 16; 이름 TP/FP/FN=15/0/0, 버전 TP/FP/FN=16/0/0. 이름및버전 Precision/Recall/F1=1.000,누락률0.000. editable자기프로젝트참조는제외하고비활성marker도선언관찰로포함했다.
- P03 bomerang: setup.py의독립정적install_requires 4이름중0개탐지. 해당목록이름Recall=0.000,누락률=1.000. 출력의전이/다른선언범위가독립라벨링되지않아Precision/F1은N/A, 확정 버전정답은없다.
- P03 syft: setup.py의독립정적install_requires 4이름중0개탐지. 해당목록이름Recall=0.000,누락률=1.000. 출력의전이/다른선언범위가독립라벨링되지않아Precision/F1은N/A, 확정 버전정답은없다.

이것은추가실행이아닌원본입력의정적검증이다. setup.py를import/exec하거나 외부빌드를실행하지않았다. 기존전체 프로젝트정책을대체하지않는후향적·제한범위분석이다. P02한범위와 P03네이름으로전체20개정확도를외삽하지않는다. 나머지부분정답의known-positive coverage는정답에있는양성의발견률일뿐전체Recall/Precision이아니다. API미실행은 부분양성커버율도N/A다.
저장소별추가정답·도구·환경은 GROUND-TRUTH-REVIEW.ko.md / data/independent-truth-current.json. 기존 양성 선언의 근거가 있는 저장소는 18개다. Requests에 runtime 직접 선언 4개 근거를 추가해도 저장소 수는 18개이며, 전체 환경의 완전 정답은 0개다.

## 처리 시간 해석

A기본은FastAPI TestClient API POST, B기본은입력준비/해시+Syft CLI+Grype CLI의합이다. 별도worker wall에는정규화·결과복사·다운로드등관측오버헤드가포함돼기본경계와같지않다. API다운로드·브라우저·Nginx/AWS시간을포함한동일한사용자체감시간비교가아니다. 직접비교가능한엄격한동일단계는없어N/A로기록하고, 가장가까운A dependency+SBOM와B Syft단계는불일치경계를명시한후보값만제공했다.
정상 시간은 source completed이며절전제외를통과한표본이다. P03/P05/J04의빈그래프·충돌시간도실행시간원본으로남지만정상기능성능우위로해석하지않는다. source partial_service_failure·timeout·413은정상통계에서제외하고개별상태로보존한다. M06정상2표본, M03정상0표본이다. 추가정상측정은하지않았다.
OSV/NVD질의시간/API시간비중은표본별비율의중앙값으로계산했다. Flask약97.9%, Poetry97.4%, M04약71.3%, M05약70.3%, M06약92.0%이며현재네트워크·익명NVDthrottle·warm DB조건의관측이다. 네트워크를제거한성능을추정하지않는다. M03부분 성공2회와실패1회의시간은 TIMING-ANALYSIS.ko.md에별도수록했다.
Grype DB는고정warm, OSV/NVD는온라인시점이다. 초기B측일부회차의fresh ZIP해제와후기검증scoped재사용은input_preparation_modes로분리한다. 이전조건차이때문에입력준비시간을같은프로토콜값으로간주하지않는다.

## Syft·Grype 기술 검토

J02/M01/M02의실제미정의ref·raw relationship·artifact존재·schema/reference구분은 SYFT-REFERENCE-REVIEW.ko.md에기록했다. 현재참조문제는원본Syft JSON관계에서target artifact가없는현상도함께관측된다. root프로젝트표현누락/변환경로원인을단정할근거는부족하다. Grype는완료됐지만누락된노드의취약점영향을정답이나반사실실행없이정량화할수없다.
추가로M04 Gradle lock의주석문구가package로관찰된사례를원문줄과대조했다. data/syft-additional-observations.json에후보오탐으로기록하고자동삭제/전역FP율계산은하지않았다.

## 표·그래프


### 실행 상태와 산출물 품질

![실행 상태와 산출물 품질](figures/01-execution-status.svg)

원래 성공 8/부분5/실패7 및 Syft CLI 완료20 판정을 보존. 참조 문제3은 독립 품질 경고다.

### 패키지 이름 탐지 개수

![패키지 이름 탐지 개수](figures/02-package-names.svg)

Maven/PyPI 공통 범위. 왼쪽은 A graph, 오른쪽은 A의 모든 관찰 layer다. API 실패는 N/A, 빈 graph는 실제 관찰값 0이며 정확도가 아니다.

### 이름·버전 관찰 집합 일치

![이름·버전 관찰 집합 일치](figures/03-set-overlap.svg)

비교 가능한13개 저장소. 우측은 비어 있지 않은 보고 버전 문자열이며 확정 버전 정답/버전 정확도가 아니다. 미확정 null을 포함한 기존 키집계는 JSON에 별도 보존.

### 언어 유형별 결과

![언어 유형별 결과](figures/04-language-cohorts.svg)

고정 코호트 Python5/Java5/다중언어10. 오른쪽은 양쪽 산출물이 있는5/4/4개만 합산하며 서로 다른 저장소의 같은 이름을 별도 계수한다.

### 실패·제한 원인 분포

![실패·제한 원인 분포](figures/05-failure-causes.svg)

복수 원인 허용. 미실행 API 제한7개에서 parser 결함이 없다고 판정한 것이 아니라 평가할 수 없다는 뜻이다. 버전 미확정8은 실행 성공과 공존한다.

### 정상 처리 시간

![정상 처리 시간](figures/06-processing-time.svg)

A API POST와 B CLI 단계 합의 경계가 다르다. 빈 그래프/lock충돌 등 부분 분석의 시간은 빈 원으로 표시하며 성능 우위가 아니다. 실패·서비스부분실패·M04절전2회차 제외; M04추가1회 포함.

### 독립 정답 확보 범위

![독립 정답 확보 범위](figures/07-independent-truth.svg)

기존 부분 선언의 양성 근거가 있는 저장소는 18개다. Requests의 기존 개발 선언 6개에 정적 runtime 직접 선언 4개를 추가했으며, 저장소 수는 여전히 18개다. 완전한 프로젝트정답0/20. HTTPX폐쇄선언 범위15이름/16pin은 별도 제한평가.

### OSV·NVD 조회 시간 비중

![OSV·NVD 조회 시간 비중](figures/08-lookup-time-share.svg)

정상 완료 표본별 조회시간/API시간 비율의 중앙값. 조회 생략·빈 그래프의 작은 비중은 보안 분석이 효율적이라는 뜻이 아니다. 네트워크 제거 시 속도 향상을 추정하지 않는다.

## 팀 전달 및 공유

VULNERABILITY-HANDOFF.ko.md에121회 SBOM/OSV/NVD/Grype경로·PURL/버전/상태·ID/별칭·조회결과·추가정답요건을정리했다. 정규화자료는private/package-lookups.all-121.jsonl, packages.all-121.jsonl, vulnerabilities.all-121.jsonl이며최종CVE정확도판정은담당팀원과합의한다.
github-share/는별도준비브랜치자료에연결할수있는선별공유패키지다. 원본backup/source/inputs/cache/env/서버설정은포함하지않았다. 대용량원본은파일별해시가있는private/raw-transfer-manifest.json으로필요한결과파일만내부접근제어저장소에전달하는계획이며이번에업로드하지않았다.
개선검토대상은Requests입력발견·Retrofit Gradle별칭범위·관계참조표현과API오류전달/진단이다. API상한·외부rate/timeout·캐시·resolve_maven=false·Lock선택·모듈환경합의는운영/실험조건의한계와분리한다. 원인을완전히분리하지못한Syft현상을도구 자체 결함으로단정하지않는다. GitHub commit/push/main 병합·AWS변경은0건이다.
