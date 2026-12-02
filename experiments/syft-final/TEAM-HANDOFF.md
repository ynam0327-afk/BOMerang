# BOMerang 20개 비교실험 팀 전달 문서

## 목적과 현재 단계

Maven/PyPI 의존성·SBOM 탐지를 동일한 고정 소스·범위·집계 규칙으로 비교하기 위한 준비 자료다. 로컬 파서 비교와 FastAPI/AWS 웹 서비스 검증은 별도 실험이다. 로컬 실행에는 AWS 업로드 상한을 적용하지 않는다. 이번 후속 단계에서 전체 20개 본실험·resolver·외부 빌드/설치는 실행하지 않았다.

## 요청한 네 항목의 확보 상태

|항목|상태|파일 위치·한계|
|---|---|---|
|최종 20개 목록·전체 고정 SHA|완료|`repositories.json`; `repositories.csv` — 이번 후속 작업에서 SHA/ZIP/범위 해시 변경 없음|
|분석 대상·파일·실제 명령/옵션|부분 완료|`commands/scopes/<ID>.json`; `commands/full-run-plan.json`; `raw/pilot-01/<ID>/*.command.json`; `raw/pilot-02/<ID>/*.command.json` — 20개 범위·명령 계획은 완료; 실제 실행 기록은 P01/J01/M03만 존재|
|BOMerang·Syft 원본 분석 결과|부분 완료|`raw/pilot-02/<ID>/graph.json`; `raw/pilot-02/<ID>/bomerang.cdx.json`; `raw/pilot-02/<ID>/syft.json`; `raw/pilot-02/<ID>/syft.cdx.json`; `raw/pilot-01/<ID>/*.stderr` — 대표 3개만 존재; 나머지 17개와 전체 반복 결과는 미생성. GitHub 공개 파일은 경로·개인정보만 익명화한 사본이며 원본은 로컬에 보존|
|누락률 기준 목록·패키지 집계 기준|부분 완료|`ground-truth/<ID>.json`; `GROUND-TRUTH-PLAN.md`; `reports/ground-truth-plan.json`; `protocol.md`; `scripts/compare.py`; `metrics/accuracy.json` — 집계 규칙 및 부분 선언 근거는 존재; 독립 완전 정답이 없어 전체 누락률·정확도는 N/A|

## 최종 20개와 범위

모든 저장소는 고정 커밋의 루트 `.` 아래 모듈을 대상으로 한다. 테스트/개발/optional 선언은 retained manifest 안에 있으면 관찰하며 설치 활성 집합과 분리한다. 공통 제외 디렉터리명은 `.git`, `target`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `out`, `node_modules`, `fixtures`, `test`, `tests`, `examples`, `vendor`, `vendored`, `dist`, `build`, `docs`이다. 대소문자를 구분하고 심볼릭 링크는 따라가지 않는다. 실제 포함/제외 경로가 각 scope 파일의 최종 근거다. scope·ZIP·커밋 해시는 그대로 유지했다.

|ID|저장소|전체 고정 SHA|루트·범위 파일 (포함/제외 파일 수)|
|---|---|---|---|
|P01|pallets/flask|`2c1b30d0503cfb064f1cb252e6614a06915a362a`|`.`, [P01](commands/scopes/P01.json) 45/189|
|P02|encode/httpx|`26d48e0634e6ee9cdc0533996db289ce4b430177`|`.`, [P02](commands/scopes/P02.json) 46/79|
|P03|psf/requests|`0e322af87745eff34caffe4df68456ebc20d9068`|`.`, [P03](commands/scopes/P03.json) 61/70|
|P04|python-poetry/poetry|`3cc663a738522c90dc2b50fcadc74e39ada4b73a`|`.`, [P04](commands/scopes/P04.json) 222/801|
|P05|pypa/pipenv|`23a8219259c2915799fdf76da10a4c0ac75aed22`|`.`, [P05](commands/scopes/P05.json) 628/479|
|J01|spring-projects/spring-petclinic|`6b2ad3e46f086bcafdb102314a605e837f582e1e`|`.`, [J01](commands/scopes/J01.json) 113/21|
|J02|apache/commons-lang|`c36653f6e2f547d8eff95f4a44ccc655caba6c5a`|`.`, [J02](commands/scopes/J02.json) 349/390|
|J03|google/guava|`8430f19596cd4440de48e31d6c5f29f3966777ed`|`.`, [J03](commands/scopes/J03.json) 2052/1291|
|J04|square/retrofit|`3e8c18a3aaf0fa3197fef7701cff9faa4e603056`|`.`, [J04](commands/scopes/J04.json) 965/145|
|J05|spring-projects/spring-security|`187895ce347cb342820b9f9eccbd594baad970d2`|`.`, [J05](commands/scopes/J05.json) 3029/4109|
|M01|apache/flink|`bd85c7e3146d871ae498b5a73dbad88a871746ca`|`.`, [M01](commands/scopes/M01.json) 11775/15933|
|M02|apache/beam|`5307bd5e7625edec09ec91aed16a4085a9139847`|`.`, [M02](commands/scopes/M02.json) 10423/4005|
|M03|GoogleCloudPlatform/microservices-demo|`c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712`|`.`, [M03](commands/scopes/M03.json) 341/23|
|M04|open-telemetry/opentelemetry-demo|`eae3e8691a3349dee133b8754ec9a47868769e98`|`.`, [M04](commands/scopes/M04.json) 634/46|
|M05|apache/sedona|`3f2cad799b8740305b418b47a825ae23c2bd01be`|`.`, [M05](commands/scopes/M05.json) 1146/2607|
|M06|apache/flink-statefun|`accd75ea0109845c4b4c0ddd74021147af1439d4`|`.`, [M06](commands/scopes/M06.json) 580/257|
|M07|apache/spark|`91cf8294f8a454b2356a2dbf215b74c6713edb81`|`.`, [M07](commands/scopes/M07.json) 5590/22130|
|M08|feast-dev/feast|`031a3b5ea758b985cf2448d79004eab63c7c05fc`|`.`, [M08](commands/scopes/M08.json) 1737/1505|
|M09|datahub-project/datahub|`fa30337081cf4ad4a0bc3159c765f8de74a738e9`|`.`, [M09](commands/scopes/M09.json) 13918/8395|
|M10|open-metadata/OpenMetadata|`a547f11699f4ab7e66ea27b27647529a78a77a97`|`.`, [M10](commands/scopes/M10.json) 22183/6318|

## 도구와 실행 환경

- BOMerang source baseline: `2d5aee09ea464931b02fdcf344d3c68eac68682b`; 소스·class 해시는 environment.json에 있다. GitHub 준비 브랜치의 후속 문서 커밋과 파서 기준 커밋을 구분한다.
- 파일럿: Python 3.14.3, Windows AMD64, Java 25, Syft 1.55.0, Grype 0.121.3. Maven/Gradle 전역 실행 파일은 파일럿 환경에 없었고 외부 wrapper를 실행하지 않았다.
- 파일럿 Java class는 기존 수정 상태였다. 그 바이너리는 게시하지 않는다. 팀 전체 실행 전 같은 frozen source의 빌드·JDK·class 해시 기준을 확정해야 한다. runner는 불일치 시 중단한다. 새 기준은 `--java-classes`와 `--java-manifest`로 명시하며 source_commit과 class SHA를 기록한다.
- Python extras/groups, Java profile/configuration, OS/architecture별 활성 환경은 아직 최종 선택하지 않았다. 파일럿 온라인 PyPI 응답은 스냅샷이 없어 미래 결과 일치를 보장하지 않는다.

## 대표 3건의 실제 실행

|ID / 저장소|유형|pilot-01 BOMerang / Syft|pilot-02 dependency / SBOM / validation / Syft|실패 원인|
|---|---|---|---|---|
|P01 pallets/flask|Python|1 / 0|0 / 0 / 0 / 0|pilot-01: `python_security_adapter` import 경로 누락. pilot-02: PYTHONPATH 보완 후 성공|
|J01 spring-projects/spring-petclinic|Java|1 / 0|0 / 0 / 0 / 0|pilot-01: `python_security_adapter` import 경로 누락. pilot-02: PYTHONPATH 보완 후 성공|
|M03 GoogleCloudPlatform/microservices-demo|Java·Python|1 / 0|0 / 0 / 0 / 0|pilot-01: `python_security_adapter` import 경로 누락. pilot-02: PYTHONPATH 보완 후 성공|

실제 argv·옵션·작업 디렉터리·환경·시각·종료코드는 `reports/pilot-verification.json` 및 각 `*.command.json`을 확인한다. 아래는 같은 실제 명령을 저장소 루트 기준으로 표현한 것이다. `<ID>`는 P01/J01/M03 각각이고 세 입력은 서로 다르다. executable 설치 위치만 portable 이름으로 바꿨다.

```powershell
$env:PYTHONPATH = ".;python-security-integration"
python -B integrated_parser.py experiments/syft-final/inputs/scoped/pilot-02/P01
python -B integrated_parser.py experiments/syft-final/inputs/scoped/pilot-02/J01
python -B integrated_parser.py experiments/syft-final/inputs/scoped/pilot-02/M03
# 각 ID의 위 stdout을 graph.json으로 보존한 뒤 수행한 후속 명령:
python -B cyclonedx_converter.py experiments/syft-final/raw/pilot-02/<ID>/graph.json -o experiments/syft-final/raw/pilot-02/<ID>/bomerang.cdx.json --name <ID>
python -B validate_cyclonedx.py experiments/syft-final/raw/pilot-02/<ID>/bomerang.cdx.json --output experiments/syft-final/raw/pilot-02/<ID>/bomerang-validation.json
syft scan dir:experiments/syft-final/inputs/scoped/pilot-02/<ID> -c experiments/syft-final/raw/pilot-02/<ID>/syft.yaml -o syft-json=experiments/syft-final/raw/pilot-02/<ID>/syft.json -o cyclonedx-json=experiments/syft-final/raw/pilot-02/<ID>/syft.cdx.json -vv
```

위 경로는 과거 기록 설명용이다. 같은 경로에 다시 실행하면 원본을 덮어쓸 수 있으므로 새 실행은 아래 benchmark.py의 새 run ID를 사용한다. 파일럿 02의 BOMerang graph 행 수는 P01=7/J01=24/M03=153, Syft 전체 artifact 행 수는 100/31/882다. 생태계·layer가 다른 행 수이므로 정확도 차이로 해석하지 않는다. BOMerang CDX 1.6 스키마와 참조 검증은 통과했다. Syft CDX 1.7은 로컬 스키마 부재로 공식 스키마 검증 N/A, 제한된 component/root 참조 검사만 통과했다.

## 전체 20개 로컬 실행기

`scripts/benchmark.py`는 repositories.json과 scope를 읽는다. `commands/full-run-plan.json`은 20개·3회·timeout 900초의 **미실행 계획**이다. 계획에는 입력 준비/네트워크 다운로드 시간이 측정에 포함되지 않는 점을 전제로 한다.

```powershell
# 아래 plan은 분석하지 않는다.
python -B experiments/syft-final/scripts/benchmark.py plan --run final-001 --repetitions 3 --timeout 900
# 본실험 시작 합의와 Java baseline 확보 후에만 실행할 명령:
python -B experiments/syft-final/scripts/restore.py P01 P02 P03 P04 P05 J01 J02 J03 J04 J05 M01 M02 M03 M04 M05 M06 M07 M08 M09 M10
python -B experiments/syft-final/scripts/benchmark.py run --execute --run final-001 --repetitions 3 --timeout 900
# 중단/실패 재개: 같은 IDs/repetitions/timeout/환경/runner와 입력 해시를 유지한다.
python -B experiments/syft-final/scripts/benchmark.py run --execute --run final-001 --repetitions 3 --timeout 900 --resume
```

고정 ZIP·선언·범위 해시 확인 후 양 도구에 동일한 물리적 입력을 제공한다. symlink 생략은 seal에 기록하고 입력 파일 집합·SHA를 실행 전후 확인한다. 실패·timeout·부분 출력·중단 attempt를 보존한다. 성공한 attempt도 artifact 해시 검증 후에만 재사용한다. 재실행은 attempt-002처럼 새 폴더를 만들며 이전 결과를 덮어쓰지 않는다. 입력 복사 도중 중단된 디렉터리도 보존하고 새 준비 경로를 사용한다.

새 결과는 `runs/<run>/<ID>/rep-01/attempt-001/`에 graph stdout, 두 도구 SBOM, Syft JSON, 명령·로그·진단, 정규화 목록, 집합 차이를 둔다. summary는 dependency/SBOM/Syft 결합 시간을 따로 기록하고 모든 실패/timeout/중단 attempt와 repetition별 최신 무결성 검증 성공을 구분한다. 중앙값/최소/최대/모표준편차를 제공한다. online/캐시 미통제 시간은 통제 성능 벤치마크로 주장하지 않는다. 취약점 시간은 아직 없다.

실행기 기능은 합성 임시 입력 단위 테스트로 검증했다. 20개 ZIP 전체를 실제 해제·실행한 E2E 검증은 미수행이며 Windows 경로·대용량·native/환경 제약은 실제 실행에서 추가 실패할 수 있다. 모든 실패를 보고하도록 구성했다.

## 원본·공개 사본 및 취약점 담당자 입력

로컬의 `raw/pilot-01/`, `raw/pilot-02/`는 byte 원본이다. GitHub의 같은 경로는 원본에서 호스트 절대 경로·이메일 등을 제거한 **익명화 사본**이다. 결과값/시간/종료코드를 새로 측정하거나 생성하지 않았다. PUBLICATION-MANIFEST.json에 로컬 byte 원본 SHA와 공개 사본 SHA·변환 여부를 연결한다. 완전 원본이 필요한 담당자는 로컬 보관본을 팀 내부 채널로 별도 전달받아 원본 SHA를 검증한다. 공개 사본을 byte 원본으로 표시하지 않는다.

|자료|대표 3개 위치|나머지 17개|
|---|---|---|
|BOMerang 그래프/SBOM|`raw/pilot-02/<ID>/graph.json`, `bomerang.cdx.json`|미생성|
|Syft JSON/SBOM|`raw/pilot-02/<ID>/syft.json`, `syft.cdx.json`|미생성|
|정규화 PURL·버전·상태·scope/group·depth·관계|`normalized/bomerang/<ID>.json`, `normalized/syft/<ID>.json`|미생성|
|독립 선언 정답|`ground-truth/<ID>.json`|20개 모두 파일 존재, 일부 원문만 보유/추출 0행인 저장소 포함; 완전 정답 아님|
|환경과 그룹|`environment.json`, `commands/scopes/<ID>.json`, 실제 command/input manifest|본실험의 활성 환경 선택 미완료|
|실패·진단·연결|`raw/pilot-01/<ID>/`, `reports/pilot-verification.json`, `reports/pilot-results.json`, `reports/vulnerability-handoff.json`|실제 실행 전 미생성|

취약점 담당자는 각 ID의 원본 SBOM과 정규화 packages를 같은 commit/scope로 연결한다. `purl`, `resolved_version`, `version_status`, `activation_status`, `depth`, `dependencies`, `scope`, `scopes`, `source_files`, 원래 도구 행을 함께 사용한다. Grype 신규 결과는 없으며 기존 DB 상태/조회시각만 environment.json에 있다.

## 정규화·집계와 독립 정답

- Python: PEP 503에 따라 `[-_.]+`를 `-`로 바꾸고 소문자화. Maven: 대소문자 유지한 `groupId:artifactId`. 생태계를 합치지 않는다. 원본 PURL과 정규화 식별자를 함께 보존한다.
- 이름 기준 키: `(ecosystem, normalized_name)`. 이름·버전 기준 키: `(ecosystem, normalized_name, resolved_version)`. 서로 다른 버전은 별개다. 보고 버전 집합 차이와 확정 버전 정답 매칭을 구분한다. qualifiers/classifier 정보는 raw PURL을 보존하며 현재 이름·버전 비교에서의 한계를 명시한다.
- graph/lock_observation/declaration/Syft artifact layer를 혼합하지 않는다. Maven/PyPI가 주 비교이고 npm/Go/Rust/GitHub Actions 등은 별도다. unknown과 버전 없는 패키지를 제거하지 않는다.
- activation은 `active`/`inactive`/`unknown`. 명시적 도구 근거가 없으면 unknown이며 현재 전체 관찰이 설치 활성 집합을 뜻하지 않는다.
- version은 `confirmed`(확정)/`inferred`(추정)/`unresolved`(미확정). Syft 버전은 현재 초안에서 inferred이며 cataloger별 독립 근거를 리뷰하기 전 confirmed로 승격하지 않는다. 기존 평가 정책은 변경하지 않았다.
- 독립 정답 현황과 20개별 도구/환경/제약/외부 실행 필요 여부는 [GROUND-TRUTH-PLAN.md](GROUND-TRUTH-PLAN.md)와 `reports/ground-truth-plan.json`을 확인한다. 선언/lock/환경별 해석을 구분하고 complete=false를 유지한다.

완전 독립 정답과 동일 비교 범위가 승인된 경우에만 TP/FP/FN을 계산한다. Precision=TP/(TP+FP), Recall=TP/(TP+FN), F1=2TP/(2TP+FP+FN), 누락률=FN/(TP+FN). 분모 0은 N/A. micro는 TP/FP/FN 합산 후 계산하고 macro는 계산 가능한 저장소 지표의 단순 평균 및 N/A 수를 함께 보고한다. 이름 매칭 후 버전 일치율과 전체 정답 대비 버전 일치율의 분모는 protocol.md에 정의했다. 현재 전체 정확도·누락률·간선·생태계 정확도는 N/A이며 도구 집합 차이를 정확도로 발표하지 않는다.

## 본실험 전 합의·검증

1. 고정 Java 소스 빌드와 JDK·바이너리 해시, 모듈별 Python/OS/architecture 및 extras/groups/profile/configuration.
2. 독립 정답의 승인 범위와 source/lock/전이·activation 근거, Syft cataloger별 버전 상태 매핑.
3. 온라인 PyPI 응답 기록/재생 또는 조회 시점 고정, cold/warm cache·반복·timeout 조건. trace_http.py는 검증 전 초안이다.
4. CVE/GHSA/PYSEC 별칭, 중복 제거, `(package identity, version, normalized vulnerability ID)` 키, DB 버전/스냅샷·조회 시점, 의존성 탐지 차이와 매칭 엔진 차이 분리, CVE 정확도 판정 기준.
5. AWS/FastAPI 통합본 SHA·ZIP 제한은 웹 서비스 실험에서 따로 확인한다. 로컬 파서 입력 크기 제한으로 사용하지 않는다.

준비 자료 공유와 20개 명령 계획은 완료했다. 본실험 시작은 이번 단계에 포함하지 않았으며, 재현 가능한 Java baseline과 범위·정답·환경 합의가 끝난 후 별도로 시작한다. main 병합은 하지 않는다.
