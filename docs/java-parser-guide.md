# BOMerang Java 의존성 분석

## 목적과 입력

Java 프로젝트의 의존성 선언을 추출하고, 해석한 버전과 패키지 연결 정보를 공통 JSON으로 전달합니다. 이후 팀의 보안 분석 모듈과 연계해 알려진 취약점을 조회하고 CycloneDX SBOM 및 대시보드 결과를 제공합니다.

입력 파일은 `pom.xml`, `build.gradle`, `build.gradle.kts`입니다. Java 소스코드의 실행 경로를 분석하거나 새로운 취약점을 발견하는 기능과는 구분합니다.

## 지원 범위

| 항목 | 문서화한 지원 범위 |
|---|---|
| Maven | 의존성 선언, 부모 POM·BOM의 관리 정보, 원격 POM 기반 하위 의존성 탐색 |
| 사용 범위 | scope·optional 등 기존 해석 로직에 따라 직접 의존성과 전이 의존성 처리 |
| 패키지 구분 | 관리 scope 식별 시 groupId·artifactId·type·classifier를 구분 |
| Gradle 선언 | 지원하는 정적 Groovy·Kotlin DSL 선언, 한 줄·여러 줄 선언 형식 |
| Gradle 관리 버전 | 명시적인 Spring Boot 플러그인 버전과 dependency-management 플러그인 조합 또는 단일 명시적 mavenBom의 지원 사례 |
| 결과 통합 | 패키지·버전 상태·연결 정보를 Python 분석 결과와 공통 구조로 전달 |

Gradle 스크립트를 실행하는 전체 의존성 해결기는 아닙니다. 동적 표현식, ext/extra 재정의, 복수 BOM, platform/enforcedPlatform, 버전 카탈로그와 프로젝트 간 설정 등은 검토한 정적 지원 범위에 포함되지 않습니다. Gradle 전체 전이 의존성 그래프를 해결한다고 보장하지 않습니다. Kotlin DSL 지원과 모든 Kotlin 플러그인 관리 버전 지원도 동일한 의미가 아닙니다.

## 버전 상태

| 상태 | 의미 | 해석 시 유의점 |
|---|---|---|
| 확정 | 선언이나 관리 설정에서 정확한 버전 근거를 확인 | 실제 설치·실행 환경까지 확인했다는 뜻은 아님 |
| 추정 | 범위 등으로 버전을 해석했으나 실제 사용 버전 확인이 더 필요 | 추정 상태를 유지하고 추가 확인 필요 |
| 미확정 | 정보 부족·지원하지 않는 표현·조회 실패 등으로 버전 결정 불가 | 사유를 전달하며 취약점 없음으로 간주하지 않음 |

## 실행 예시

아래 명령은 이 문서를 작성할 때 확인한 통합 파서 인터페이스 기준입니다. `integrated_parser.py`와 `src/main/java`가 위치한 저장소 루트를 작업 디렉터리로 사용합니다.

JDK 17 이상 및 저장소에서 지정한 Python 실행 환경이 필요합니다. 필요한 Python 패키지는 저장소 루트에서 `python -m pip install -r ci/requirements.txt`로 설치합니다.

```powershell
# Java exporter 컴파일
javac --release 17 -encoding UTF-8 -sourcepath src/main/java -d target/classes src/main/java/com/bomerang/JsonDependencyExporter.java

# 의존성 추출
python integrated_parser.py "C:\projects\sample" --java-classes target/classes

# 원격 POM·지원하는 관리 버전 조회와 보안 결과 생성
python integrated_parser.py "C:\projects\sample" --java-classes target/classes --resolve-maven --security-output output/java-sample --nvd --cyclonedx
```

명령은 이번 문서화 작업에서 새로 실행한 것이 아닙니다. 원격 POM·OSV·NVD 조회는 네트워크와 외부 서비스 상태의 영향을 받습니다. `--nvd`와 `--cyclonedx`는 `--security-output`과 함께 사용합니다. 독립적인 예제·프로젝트를 한꺼번에 병합하면 해석 범위가 달라질 수 있으므로 분석할 프로젝트 단위를 분리합니다.

## 결과 확인

기존 통합 인터페이스의 주요 출력은 `graph.json`, `packages.json`, `scan.json`, `normalized.json`, `matched.json`, `priority.json`, `bom.cdx.json`입니다. 대시보드의 실제 다운로드 이름은 배포 버전과 다를 수 있습니다.

패키지 이름·버전 상태, 의존성 연결, 취약점 영향 패키지 참조, 점수 보류 사유를 확인합니다. 조회 실패와 알려진 취약점 없음, 실제 0점과 점수 누락을 구분해야 합니다. 알려진 취약점의 발견은 실제 공격 가능성 확정과 다릅니다.

## 검증 근거

기존 Java 관리 버전·scope 회귀 테스트는 `test_gradle_inline.py`, `test_gradle_missing_version.py`, `test_gradle_managed.py`, `test_maven_managed_scope.py`, `test_remote_maven.py` 등에 있습니다. 전체 실행 방법과 집계는 [CI README](../ci/README.md)를 따릅니다. 루트 README에 기록된 전체 통과 수는 Java 단독 수치가 아닙니다. 이 문서 추가 작업에서는 테스트를 새로 실행하지 않았고 현재 AWS 동작도 확인하지 않았습니다.
