# 최종 비교실험 사전 프로토콜 (팀 합의 대기)

기준일: 2026-12-02 (Asia/Seoul). 이번 단계는 후보 검증·입력 고정·실행 가능성 확인이다. 전체 20개 정확도·성능 실험과 CVE 정확도 판정은 팀 합의 후 수행한다. 파서·버전 선택·취약점 정책을 변경하지 않는다.

## 입력과 분석 단위

`repositories.json`은 최종 제안 20개와 전체 SHA, 기본 브랜치, 날짜의 종류, 라이선스 근거, 파일 수, 압축/해제 크기, 선언 파일과 스냅샷 해시를 담는다. P01~P03은 기존 실험 커밋을 재사용한다. 대체 전 후보와 대체 후보의 증거 ID는 별도로 보존한다. 최신 브랜치를 다시 조회한 결과를 고정 스냅샷으로 바꾸어 쓰지 않는다.

`commands/scopes/<ID>.json`의 포함·제외 목록을 실행 전에 고정한다. 기본 범위는 저장소 루트의 모든 하위 모듈이며 제외 디렉터리명은 `.git`, `target`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `out`, `node_modules`, `fixtures`, `test`, `tests`, `examples`, `vendor`, `vendored`, `dist`, `build`, `docs`이다. 디렉터리명은 대소문자를 구분한다. `example` 등 유사 이름은 자동 제외되지 않으며, 실제 포함/제외 파일 목록이 최종 근거다. 파일명만으로 선택하는 방식은 사용하지 않는다.

두 도구는 이 정책으로 물리적으로 복사한 동일한 디렉터리를 분석한다. 실행 전 전체 입력 파일의 SHA-256을 기록하고 실행 후 변경 여부를 검사한다. 심볼릭 링크는 따라가지 않으며 대표 사례에서 생략한 링크를 기록한다. 20개 전체 실행 전에는 링크 정책을 각 아카이브에 검증하고 같은 방식으로 적용한다. 저장소 전체 아카이브와 분석 범위를 적용한 입력은 서로 다른 산출물이다.

이는 **소스 관찰 실험**이다. retained POM/Gradle/pyproject/lock에 선언된 테스트·개발·선택 의존성은 관찰 대상으로 보존하지만, 활성 설치 환경의 의존성으로 간주하지 않는다. 서로 다른 하위 모듈의 버전/marker/group을 하나의 설치 환경으로 해석하지 않는다. 원본 그래프, 전체 lock 관찰, 직접 선언을 별도 layer로 집계한다. 활성 집합은 별도 실험으로 취급한다.

활성 실험에서는 저장소별 Python/OS/architecture/extras/groups, Java/Maven/Gradle 버전, profile/configuration/scope를 팀이 사전에 선택한다. 현재 파일의 `not selected`는 설정이 없음을 뜻하며 기본 환경이 모든 프로젝트에 적합하다는 뜻이 아니다. 대표 실행은 Python 3.14.3, Windows AMD64, Java 25를 사용했고 외부 프로젝트를 빌드하지 않았다. J01의 선언 Java 17과 실행 JVM 25를 구분한다. Java 원격 해석은 비활성이다.

## 도구와 실행

로컬 BOMerang은 `2d5aee09ea464931b02fdcf344d3c68eac68682b` 소스에 기준을 둔다. 기존 Java `.class` 일부가 수정 상태이므로 이 환경의 실험은 저장된 바이너리 해시로만 식별한다. 이 바이너리를 동결 소스의 재현 가능한 공식 빌드라고 주장하지 않는다. 전체 실험 전 고정 소스의 별도 빌드 산출물을 준비하고 모든 분석에 동일하게 사용해야 한다. 이 작업에서 기존 `.class`를 교체하거나 Java 코드를 변경하지 않았다.

Syft 1.55.0, Grype 0.121.3을 사용한다. 실행 시 버전 불일치는 중단해야 한다. CLI 옵션 근거는 로컬 `integrated_parser.py`, `cyclonedx_converter.py`, `syft scan --help`다. BOMerang 의존성 분석은 `integrated_parser.py <input>`이고 SBOM 생성은 별도 `cyclonedx_converter.py <graph> -o <output>`이다. 이 방식은 보안 파이프라인의 시간을 의존성 시간과 분리한다. `--security-output`은 OSV 파이프라인도 실행하므로 대표 의존성 파일럿에서는 사용하지 않았다. `PYTHONPATH`에 저장소 루트와 `python-security-integration`을 포함한다.

각 명령에 argv/cwd/환경변수 allowlist/시각/경과시간/종료코드/timeout/stdout/stderr/출력 해시를 보존한다. BOMerang stdout JSON과 parser 내부 오류·미확정 버전·충돌도 검사한다. 종료코드 0만으로 분석의 완전성을 판정하지 않는다. 실행 중 발생한 실패도 모두 보존한다. 파일럿 01의 환경 설정 실패와 파일럿 02의 재검증을 별도 기록한다.

현재 파일럿의 PyPI 질의는 온라인이며 응답 스냅샷이 없다. 버전 선택 정책을 변경하지 않았으며 동일 입력만으로 미래의 온라인 결과가 같다고 보장하지 않는다. 본 실험은 `trace_http.py`의 record/replay 방식으로 원본 응답·URL·헤더·본문 해시를 고정하고 replay 누락을 오류로 처리하는 방식까지 검토한다. 이 HTTP wrapper는 아직 실환경 검증하지 않은 초안이며 본 실험 채택 전 record/replay 결과 일치·오류 재생·누락 시 네트워크 차단을 검증한다. 도구의 원래 버전 결정 로직은 그대로 둔다.

## 독립 정답

`ground-truth/<ID>.json`은 도구 결과와 무관하게 원본 선언 파일에서 추출한 **부분 선언 근거**다. `complete=false`, `scope_approved=false`를 유지한다. Maven dependencyManagement/BOM/parent/profile, 동적 Gradle/setup.py, lock 환경 선택, 전이 관계를 완전히 해석하지 않는다. 제약 파일의 항목 자체를 직접 의존성으로 추가하지 않는다. requirements의 생성된 pin은 직접/전이 구분이 미확정일 수 있다. 동적 부분을 임의로 실행하지 않는다.

Python은 고정 lock의 registry/source/marker/extras/group와 공식 패키지 메타데이터를 대조하고, 필요하면 승인된 격리 환경에서 공식 패키지 관리 도구의 해결 결과를 확보한다. 소스 설치·sdist 메타데이터 생성은 build backend/설치 스크립트를 실행할 수 있다. wheel 메타데이터 우선 검토 및 별도 승인이 필요하다. Java는 승인된 격리 환경에서 Maven dependency tree/effective POM 또는 Gradle configuration별 해석 결과를 확보한다. Gradle과 Maven plugin/wrapper는 외부 코드를 실행할 수 있으므로 이번에는 실행하지 않는다. 구체적인 resolver 버전·명령·네트워크·캐시·실행 가능한 코드 위험을 별도 제안한 후 승인받는다.

정답 행에는 생태계, 원래/정규화 이름, 버전 조건과 확정 버전, PURL, source, 직접/전이/unknown, 활성/비활성/unknown, marker, scope/group, 관계, 판단 근거, 확보 범위와 신뢰도를 유지한다. 선언에서 확정되지 않는 버전을 임의로 채우지 않는다. BOMerang과 Syft의 합집합·교집합을 정답으로 사용하지 않는다.

## 정규화와 집계

이름 키는 `(ecosystem, normalized_name)`, 주 평가 키는 `(ecosystem, normalized_name, confirmed_resolved_version)`이다. Python은 PEP 503 방식으로 `[-_.]+`를 `-`로 치환하고 소문자화한다. Maven은 대소문자를 유지한 `groupId:artifactId`이다. PURL percent decoding 후 namespace/name을 구분하고 canonical PURL을 따로 기록한다. package type/classifier/qualifier의 식별상 의미는 유지해야 하며, 현재 초안 canonical PURL은 이름·버전 비교용이다. 원본 PURL도 항상 보존한다. 동일 패키지의 서로 다른 버전을 병합하지 않는다.

확정/추정/미확정 버전은 별도이다. Syft가 보고한 문자열만으로 독립된 확정 근거라고 간주하지 않아 현재 초안에서는 inferred로 표기한다. lock/cataloger/설치 메타데이터 근거를 리뷰한 뒤 사전에 매핑을 확정해야 주 평가를 수행할 수 있다. 추정·미확정 행은 제거하지 않고 주 버전 매칭에서는 unmatched claim으로 보존한다. 미확정/추정 탐지의 TP/FP 처리와 범위 합의가 끝나기 전 실제 점수를 발표하지 않는다.

`graph`, `lock_observation`, `declaration`, Syft `artifact`는 별도 layer다. 각 layer 안에서 관찰 전체/활성/비활성/unknown, 직접/전이/unknown, 개발/선택을 분리한다. 현재 직접/전이 판단이 없는 행은 unknown으로 유지한다. Maven/PyPI만 주 비교에 넣고 GitHub Actions/npm/Go/Rust 등은 별도 기타 생태계 집계에 넣는다. 도구의 패키지 개수 차이를 정확도 차이라고 해석하지 않는다.

## 지표와 분모

독립 정답과 비교 범위가 완전하고 승인되었을 때만 TP/FP/FN을 계산한다. 불완전한 정답 범위 밖의 탐지를 FP로 단정하지 않는다. `compare.score`는 정답의 independent/complete/scope_approved와 확정 버전을 검사하며 미충족 시 N/A를 반환한다.

* Precision = TP/(TP+FP)
* Recall = TP/(TP+FN)
* F1 = 2TP/(2TP+FP+FN)
* 누락률 = FN/(TP+FN)
* 이름 매칭 후 버전 일치율 = 버전까지 일치한 고유 이름 수 / 이름이 매칭된 고유 이름 수
* 정답 전체 대비 버전 일치율 = 정확한 버전 쌍 TP / 전체 정답 이름·버전 쌍 수

버전 지표와 함께 이름 매칭 수와 정답 버전 쌍 수를 보고한다. 분모 0은 null/N/A이며 100%로 처리하지 않는다. 이름·버전 집합을 함께 제공해 이름 탐지 성공/버전 불일치를 구분한다. 간선 정확도는 정답의 방향 있는 간선에 대해 TP/FP/FN을 따로 계산하며 간선 정답이 없으면 N/A다. 생태계 식별 정확도는 독립 식별 정답이 있는 행을 분모로 사용한다. SBOM 유효성은 스키마와 reference 무결성을 구분하며 패키지 정확도를 뜻하지 않는다. 파일럿 BOMerang CDX 1.6은 로컬 공식 스키마와 참조 검증을 통과했다. Syft CDX는 1.7이므로 1.6 검증기로 검사하지 않았고 공식 1.7 스키마 검증은 미수행이다. Syft component/root 참조 무결성의 제한된 검사는 별도 기록했다.

저장소별·생태계별 보고 후 micro는 TP/FP/FN을 합산해서 비율을 다시 계산한다. macro는 계산 가능한 저장소의 비율만 단순 평균하고 제외된 N/A 수를 함께 보고한다. 다른 layer·환경·도구·생태계를 한 분모로 섞지 않는다. 현재 완전 정답이 없으므로 모든 최종 정확도/누락률 및 micro/macro 값은 N/A다.

## 시간 측정

팀 합의 후 동일 시스템·입력·스냅샷 응답·도구 버전으로 최소 3회 반복한다. 의존성 분석, SBOM 변환, 취약점 분석, 전체 파이프라인 시간을 분리하고 중앙값/최솟값/최댓값/표준편차와 성공/실패/timeout 수를 보고한다. 실패 시간도 별도 표에 남긴다. Syft의 한 명령이 분석과 두 SBOM 직렬화를 함께 수행하면 이를 결합 시간으로 표시하고 BOMerang의 그래프 시간과 바로 동등 비교하지 않는다. cold/warm cache, DB/네트워크 다운로드, 초기화, 입력 준비 포함 여부를 통제한다. 대표 실행은 병렬 실행한 1회 파일럿이므로 성능 비교 수치로 사용하지 않는다.

## 취약점 연계

현재 Grype DB는 기본 허용 기간을 초과해 유효하지 않다. 버전·built/from/schema·조회시각·오류는 environment.json에 보존했다. DB 정책을 바꾸거나 업데이트하지 않았다. CVE/GHSA/PYSEC 별칭과 중복 처리, 동일 DB 시점, 패키지 식별자·버전·정규화 취약점 ID 키를 담당자와 합의한다. 도구별 SBOM의 의존성 탐지 차이와 매칭 엔진 차이를 분리하고, 가능하면 동일 독립 정답 SBOM을 두 엔진에 입력하는 별도 실험을 설계한다.

전달 자료는 고정 SHA/범위 manifest, 원본 SBOM, 원본 graph/diagnostics, 정규화 패키지/PURL/버전 상태/활성 상태/scope/group/depth/관계, 독립 정답과 한계, 환경/도구/DB 정보다. 아직 생성하지 않은 취약점 원본이나 완전 정답을 존재하는 것으로 표시하지 않는다.

## 보존과 공유

기존 실험 폴더는 수정하지 않는다. 원본·실행 로그는 run별 새 디렉터리에 저장하며 동일 run ID 재사용은 실패한다. 정규화 결과는 별도 파일이며 원본 해시로 연결한다. `SHA256SUMS`와 공유 목록은 외부 아카이브·전체 소스·scoped 복사본·캐시·가상환경을 제외한다. 대용량 제3자 선언/lock 근거에는 원저작권·라이선스를 유지한다. 100 MiB 이상 단일 파일은 공유 전 분할 또는 Release 보관을 검토하되 업로드는 하지 않는다. AWS/FastAPI 통합본 식별자와 ZIP 업로드 제한은 자료가 없어 확인 불가이며 크기가 작다는 이유만으로 통과라고 표시하지 않는다.

커밋·push·main 변경·배포·외부 저장소 빌드/설치는 이번 승인 범위에 없다.
