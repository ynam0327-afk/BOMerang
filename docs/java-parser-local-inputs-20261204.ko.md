# Java 파서 개선 및 고정 소스 재검증

검토일: 2026-12-04. 기준 커밋: 64f84ab6bda01c5c3cbdc4d659941af66b9491ea.
최초 검증 브랜치: fix/java-local-model-and-catalog. 공유 준비 브랜치: fix/java-parser-release-20261204 (main b666bef 기준, Java 관련 기준 소스 내용 동일). 최초 검증 이후의 게시·배포 상태는 별도 인계 결과로 확인한다.

이번에는 결과 검토에 이어 실제 파서와 통합 진입점을 수정했다. 기존 비교실험의 결과·원본 SBOM·121회 처리시간은 수정하지 않았다.

## 변경 사항

1. Maven 기본 정적 파싱에서 로컬 부모 POM의 속성·관리 버전·관리 scope를 읽는다. 기본 ../pom.xml, 명시 relativePath, relativePath 비활성화, 부모 GAV 일치 여부, 자식 설정 우선순위를 처리한다. 중첩·복합 속성식을 해석하고 순환/과도한 부모 체인은 중단한다. 분석 루트 밖의 부모 파일과 심볼릭 링크 대상은 통합 진입점에서 차단한다. 비활성 profile 관리 목록을 섞지 않는다.
2. Gradle 기본 카탈로그 gradle/libs.versions.toml의 정적 문자열·단일 행 inline library, versions의 정적 문자열, version.ref, group/name, bundle 참조와 Kotlin .get() 접근을 지원한다. 같은 프로젝트의 상위 카탈로그를 찾되 별도 settings가 있는 포함 빌드의 경계를 넘지 않는다.
3. 사용자 정의 .gradle/.gradle.kts 파일을 통합 분석에 포함한다(settings 파일 제외). dependencies 블록의 명시 선언을 읽고 comments·문자열·constraints·buildscript를 실제 라이브러리 선언과 구분한다. 추가 compileOnly/test/optional 구성을 처리하며 opensamlFiveMain 구성의 scope는 unknown으로 둔다.
4. 로컬 해석과 실제 원격 조회 시도를 구분해 graph_resolution_status를 기록한다. 새 버전 근거에는 부모 POM/카탈로그 파일과 declared_requested 의미, build_selected_version_verified=false를 남긴다. 카탈로그의 요청 버전을 실제 빌드가 선택한 버전이라고 주장하지 않는다.
5. Java 실행의 표준 출력은 JSON만 전달하도록 JVM 로그 설정을 초기화하고 경고를 stderr로 전달한다. JAVA_TOOL_OPTIONS에서 활성화한 컨테이너 진단 로그가 JSON 앞에 붙는 현상을 재현해 전용 회귀 테스트를 추가했다. 최초 전체 회귀의 일시적 파싱 오류는 원래 stdout 내용이 보존되지 않아 같은 원인이었다고 확정하지 않았다.

## 결과

아래는 앞서 확보한 고정 소스와 유한한 참조 집합에 대해 파일별 exporter를 실행한 결과다. HTTP 업로드·전체 시스템 재실험이나 설치 환경 정확도가 아니다.

| 대상 | 기준 실험 관측 | 수정본 로컬 검증 |
|---|---|---|
| J01 Petclinic / Maven 직접 버전 | 정확한 이름·버전 2/22 | 2/22 유지, 이름 22/22 |
| J02 Commons Lang / Maven 직접 버전 | 2/7 | 2/7 유지, 이름 7/7 |
| J03 Guava / 기본 JRE reactor 직접 버전 | 0/17 | 14/17, 이름 17/17 |
| J04 Retrofit / 명시 선언 이름 | 0/34 | 34/34, 정적 요청 버전 쌍 34/34 |
| J05 Spring Security / 명시 선언 이름 | BOMerang HTTP 413로 N/A | 파서 단독 94/105, 버전이 명시된 정적 참조 쌍 15/30 |

Guava의 나머지 3쌍은 기존 SNAPSHOT 미확정 정책을 유지한 결과다. Guava 핵심 guava 모듈의 의존성 5개는 모두 공식 Maven 참조 버전과 일치했다. 임의의 최신 버전 추정이나 원격 다운로드로 값을 채우지 않았다.

Spring Security의 나머지 이름 11개는 platform(...)으로 선언한 BOM이다. 이번 카탈로그 직접 라이브러리 구현은 이를 일반 실행 라이브러리 노드로 추가하지 않았다. 미확정 버전은 그대로 남기며, 서버의 기존 HTTP 413이 해결됐다는 의미는 아니다.

## 검증

- Python Java·통합 회귀 46건 통과(기존 29건 + 새 17건), 실패·skip 0.
- 기존 Java JUnit 10건 통과, 실패·skip 0.
- Java 17 런타임에서 실행했다. 제공 클래스는 JDK 21의 --release 17로 빌드하고 class major version 61을 확인했다.
- 실제 source 파일 5개 저장소에 적용한 파일별 평가 결과 JSON과 요약을 포함했다.
- 기준 저장소에 대한 git apply --check, 소스 해시 검사, 임시 기준 사본에 패치 적용, 재적용, 관련 없는 수정 거부를 확인했다.

## 남아 있는 범위

- 원격 parent/BOM을 읽어 모든 관리 버전을 채우는 기본 동작으로 변경하지 않았다. 로컬 parent의 직접 dependency 전체 상속, 활성 profile 선택, Maven type/classifier 전체 모델, Gradle 실제 conflict resolution을 완성한 기능이 아니다.
- TOML 전체 문법 파서가 아니다. 여러 줄/rich version/사용자 정의 카탈로그 import 등의 미지원 표기는 추정하지 않고 미지원 또는 미확정으로 남긴다. 기본 catalog 밖의 import와 Gradle platform 관리의 전체 정적 해석은 추가 작업이다.
- 사용자 정의 Gradle 파일을 탐색한다고 그 파일의 코드가 실제 빌드에서 실행되었다는 뜻은 아니다. 테스트/선택 구성/조건부 선언의 활성 여부도 별도다.
- 전이 의존성 전부 또는 compileClasspath의 HttpClient 사례 3건을 이번 직접 선언 개선만으로 탐지하게 됐다고 주장하지 않는다.
- 전체 CVE 정확도는 N/A를 유지한다. 취약점 매처·위험도 모델·API 입력 제한·배포 코드는 수정하지 않았다.
- GitHub push/PR, AWS 배포, 20개 저장소 전체 시스템 재실험은 이번 작업에 포함되지 않는다.

## 기준 문서

- https://maven.apache.org/pom.html#inheritance
- https://docs.gradle.org/current/userguide/version_catalogs.html
