# 최종 준비 결과 (2026-12-02 KST)

최종 20개 입력을 고정하고 대표 3건의 실행 가능성을 확인했다. 전체 비교실험과 최종 정확도·CVE 판정은 팀 합의 후 진행한다.

## 1. 기존 GitHub 자료

실제 원격 main은 `b666beffeee7e91841171eef5525dde79fc09f64`이다. 로컬 HEAD/origin-main은 동결 SHA `2d5aee09ea464931b02fdcf344d3c68eac68682b`이다. 원격 ZIP과 로컬 파일의 SHA-256을 대조했다. 조사된 상태별 건수: {"GitHub 반영 완료": 2, "로컬에만 존재": 1428, "로컬 수정본; GitHub 버전 별도 존재": 4, "GitHub 반영 완료; 로컬 조사 제외 범위 또는 미보유": 2}. 파일별 근거는 historical-inventory.json이다.

반영 완료 예시는 `accuracy-tests/gold/flask.json`, `accuracy-tests/repository_cases.json`이다. 일부 lock 검증 문서/정답은 원격과 로컬의 내용이 다르므로 같은 결과로 재사용하지 않는다. upstream-main.json에 원격 파일 목록·해시를 보존했다.

## 2. 로컬 자료와 재사용

`syft-comparison/`에는 BOMerang 원본 graph/CDX, Syft JSON/CDX, Grype JSON과 DB/실행 로그, 비교 스크립트, 기존 accuracy protocol과 보고서가 있다. `bomerang_syft_comparison/runs/20261117-234258-2f6bcc/`에는 Flask/HTTPX/Requests 전체 고정 커밋·입력 ZIP 해시·AWS/Syft 결과 연결 manifest가 있다. `docs/lock-support/`, `docs/lock-review/`에는 지원 전후 snapshot 비교가 있다. 이 자료는 보존했으며 이번 범위/동결 도구와 같다고 검증되지 않아 최종 정확도에 재집계하지 않았다. 원본 선언의 이름 기준 평가와 설치/전이 버전 기준 평가는 서로 다르다.

P01~P03의 고정 커밋과 새 다운로드 ZIP 해시는 과거 manifest와 일치한다. 과거 Requests 압축 해제는 symlink 때문에 한 차례 실패한 기록이 있으므로 과거 status=ready 여부를 단정하지 않았다. 이번 입력 검증은 ZIP 자체와 선언 원문을 기준으로 했다.

## 3. 미생성·확인 불가

20개 전체의 새 scanner 결과, 완전한 독립 전이 정답, 공식 resolver 출력, 승인된 활성 환경, 3회 반복 성능 결과, CVE 별칭 정책 및 최종 취약점 정확도는 미생성이다. 별도 FastAPI/AWS 통합본의 위치·정확한 SHA·ZIP 업로드 상한은 확인 불가다. 저장소별 압축/해제 크기는 실측했지만 AWS 통과로 표시하지 않았다. 기존 회귀 694 PASS는 사용자 제공 기준이며 이번에 다시 실행한 수치가 아니다.

## 4. 최종 20개와 고정 커밋

|ID|저장소|전체 SHA|라이선스 근거|
|---|---|---|---|
|P01|pallets/flask|`2c1b30d0503cfb064f1cb252e6614a06915a362a`|BSD-3-Clause|
|P02|encode/httpx|`26d48e0634e6ee9cdc0533996db289ce4b430177`|BSD-3-Clause|
|P03|psf/requests|`0e322af87745eff34caffe4df68456ebc20d9068`|Apache-2.0|
|P04|python-poetry/poetry|`3cc663a738522c90dc2b50fcadc74e39ada4b73a`|MIT|
|P05|pypa/pipenv|`23a8219259c2915799fdf76da10a4c0ac75aed22`|MIT|
|J01|spring-projects/spring-petclinic|`6b2ad3e46f086bcafdb102314a605e837f582e1e`|Apache-2.0|
|J02|apache/commons-lang|`c36653f6e2f547d8eff95f4a44ccc655caba6c5a`|Apache-2.0|
|J03|google/guava|`8430f19596cd4440de48e31d6c5f29f3966777ed`|Apache-2.0|
|J04|square/retrofit|`3e8c18a3aaf0fa3197fef7701cff9faa4e603056`|Apache-2.0|
|J05|spring-projects/spring-security|`187895ce347cb342820b9f9eccbd594baad970d2`|Apache-2.0|
|M01|apache/flink|`bd85c7e3146d871ae498b5a73dbad88a871746ca`|Apache-2.0|
|M02|apache/beam|`5307bd5e7625edec09ec91aed16a4085a9139847`|Apache-2.0|
|M03|GoogleCloudPlatform/microservices-demo|`c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712`|Apache-2.0|
|M04|open-telemetry/opentelemetry-demo|`eae3e8691a3349dee133b8754ec9a47868769e98`|Apache-2.0|
|M05|apache/sedona|`3f2cad799b8740305b418b47a825ae23c2bd01be`|Apache-2.0|
|M06|apache/flink-statefun|`accd75ea0109845c4b4c0ddd74021147af1439d4`|Apache-2.0|
|M07|apache/spark|`91cf8294f8a454b2356a2dbf215b74c6713edb81`|Apache-2.0|
|M08|feast-dev/feast|`031a3b5ea758b985cf2448d79004eab63c7c05fc`|Apache-2.0|
|M09|datahub-project/datahub|`fa30337081cf4ad4a0bc3159c765f8de74a738e9`|Apache-2.0|
|M10|open-metadata/OpenMetadata|`a547f11699f4ab7e66ea27b27647529a78a77a97`|Apache-2.0|

제외·대체 근거는 selection-decisions.json에 있다. Py4J/steady/Zeppelin은 Python 제품 의존성 근거가 부족했고 moqui-jep은 Java 소스가 없었다. 대체는 Flink, Beam, Flink Stateful Functions, Feast다. Deephaven은 추가 대안으로 조사했으나 루트 라이선스 범위를 확정하지 못해 선정하지 않았다. setup.py 중심 프로젝트의 BOMerang 지원 제약은 그대로 남겨 평가 대상으로 유지했다.

## 5. 범위와 입력 증거

repositories.json/csv에 기본 브랜치, 커밋 날짜와 날짜 종류, 코드 존재, 선언·lock 경로, 라이선스, 파일 수·용량, 난이도, 분석 가능성, 정답 확보 가능성, AWS 상태를 담았다. `commands/scopes/<ID>.json`은 실제 포함/제외 파일·선언의 SHA-256을 고정한다. `inputs/manifests/<evidence_id>/`의 원문과 archive SHA-256으로 출처를 추적한다. 전체 아카이브와 대표 소스 복사본은 공유 대상에서 제외한다.

## 6. 실행 명령과 환경

README의 pilot.py는 현재 구현의 positional project_dir와 별도 CycloneDX CLI를 사용한다. raw/pilot-02/<ID>/*.command.json이 실제 argv/cwd/options/환경/시각/시간/종료코드를 기록한다. PYTHONPATH를 보완하기 전 pilot-01은 BOMerang 3건 모두 import 실패했고 Syft 3건은 성공했다. 실패 로그를 보존했다. pilot-02에서는 3건 모두 재검증에 성공했다. Java class가 dirty인 점, 온라인 PyPI 응답이 고정되지 않은 점 때문에 본 실험의 최종 실행 환경으로 승인된 상태는 아니다.

## 7. 독립 정답과 지표

ground-truth/<ID>.json은 원본 TOML/XML/requirements에서 독립 추출한 부분 근거다. 동적 선언·parent/BOM·전이·lock 선택 한계를 명시했고 complete=false를 유지한다. protocol.md에 PEP503, Maven group:name, 버전 상태/환경/layer 분리, Maven/PyPI 공통 범위, TP/FP/FN, 버전 일치율 분모, N/A, micro/macro 기준을 정의했다. metrics/accuracy.json의 최종 점수는 모두 N/A다. compare.py와 test_compare.py는 불완전 정답 및 미확정 버전의 오판정을 막는다.

## 8. 원본·정규화·담당자 전달

raw/<run>/<ID>/의 graph/Syft JSON/CDX/stdout/stderr/command/input manifest/artifact manifest는 수정하지 않는다. normalized/<tool>/<ID>.json과 pilot-results.json은 원본 해시로 연결한다. Grype는 기존 DB가 기본 유효기간을 초과해 이번에는 실행하지 않았다. 담당자에게 고정 SHA/범위, 원본 SBOM/graph, 정규화 PURL·버전/활성 상태·scope/group/depth/관계, 부분 정답과 한계, environment.json의 DB 정보를 전달할 수 있다. 신규 취약점 원본은 아직 없다.

## 9. 대표 실행 결과

|ID|BOMerang graph 행|전체 lock 관찰 행|Syft 전체 artifact 행|BOMerang CDX 스키마·참조|
|---|---:|---:|---:|---|
|P01|7|84|100|통과|
|J01|24|0|31|통과|
|M03|153|0|882|통과|

위 숫자는 layer와 생태계가 다른 원본 행 수이며 정확도 비교값이 아니다. Maven/PyPI의 이름 교집합·차집합과 기타 생태계는 pilot-results.json에 분리했다. 선언 오류·충돌·parser stderr·미확정 버전도 같은 파일에 보존했다. Syft는 분석과 SBOM 직렬화가 한 명령에 포함된다. 실행 시간과 실패는 metrics/pilot-times.json에 있으며 병렬 1회 파일럿이라 성능 순위를 매기지 않는다. Syft의 CycloneDX 출력은 1.7이고 로컬 보존 스키마는 1.6이어서 Syft 공식 스키마 검증은 N/A다. Syft의 component/root 의존성 참조 무결성 검사만 별도로 통과했다. 세부 한계와 단계별 시간은 sbom-and-stage-validation.json에 있다. vulnerability-handoff.json은 생성된 파일과 아직 없는 파일을 구분한다.

## 10. 공유 파일과 남은 합의

reports/share-files.json과 SHA256SUMS로 신규 공유 파일을 확인한다. 기존 자료는 historical-inventory.json에서 별도로 구분한다. 전체 외부 소스/ZIP·캐시·가상환경은 제외했다. GitHub 커밋·push·main 변경, AWS/홈페이지 수정, 외부 설치·빌드는 하지 않았다.

본 실험 전에 ① 범위 정책과 각 모듈의 환경/extras/groups/profile/scope, ② dirty Java 바이너리를 대체할 고정 소스 빌드, ③ Syft cataloger별 버전 근거 매핑, ④ resolver 실행 방법과 독립 완전 정답, ⑤ PyPI 응답 기록/재생, ⑥ 취약점 DB 시점과 별칭 정책, ⑦ AWS ZIP 상한/통합본 SHA, ⑧ 3회 반복 및 캐시·네트워크 조건을 합의해야 한다.
