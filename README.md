# BOMerang

Python 및 Java 프로젝트의 선언 파일을 분석해 의존성 그래프를 만들고,
CycloneDX SBOM과 선택적 취약점 분석 파이프라인으로 전달합니다.


## Java 파서 지원

`pom.xml`, `build.gradle`, `build.gradle.kts`의 의존성 선언을 분석합니다.
Maven의 원격 POM·관리 버전·하위 의존성 해석과 Gradle의 정적 선언·일부 BOM 관리 버전 해석을 지원합니다.
Gradle 전체 solver 또는 모든 전이 의존성 해결을 의미하지 않습니다.
입력 형식, 실행 옵션과 버전 상태는 [Java 파서 안내](docs/java-parser-guide.md)를 참고하세요.

## Python Lock 파일 지원

프로젝트 폴더에서 Lock 파일과 인접 선언 파일을 자동 탐색하고 프로젝트 단위로 연결합니다.
기존 `requirements.txt`, `pyproject.toml`, Poetry 선언 및 constraints 분석 경로를 유지합니다.

| 파일 | 지원 범위 |
|---|---|
| `uv.lock` | version 1, revision 0–3; 확정 버전, source, 의존 간선, 환경 분기, extras/dev 및 editable/virtual workspace |
| `poetry.lock` | lock-version 1.0, 1.1, 2.0, 2.1; 조건부 의존성, optional/groups, extras 및 선언 content hash 확인 |
| `Pipfile.lock` | pipfile-spec 6; default/develop, 확정 버전, Marker, index/source 및 인접 Pipfile 선언 |
| `pylock.toml`, `pylock.<name>.toml` | PEP 751 1.0; 패키지·버전·source, 집합 Marker, 기본 그룹 및 명시적 감사 간선 |

Lock 파싱 자체는 패키지 설치, 외부 스크립트 실행 및 PyPI 조회를 하지 않습니다.
프로젝트에 Lock 없는 별도 하위 프로젝트가 있으면 해당 프로젝트는 기존 분석 경로를 사용합니다.

### 활성 그래프와 전체 목록

- `dependencies`: 선택한 환경·extras·groups에서 검증된 활성 외부 패키지와 의존 간선.
- `lock_packages`: 비활성·조건 미확정·로컬 프로젝트를 포함한 전체 잠금 레코드.
- `lock_documents`: 형식, 검증·freshness 상태, 패키지 수 및 진단.
- 기존 `declarations`, `declaration_packages`, `declaration_errors`, `dependency_conflicts`도 유지합니다.

기본 Marker 환경은 현재 Python 프로세스입니다. 명시적으로 전달한 환경에 필요한 변수가
없으면 호스트 값으로 채워 활성화하지 않고 `unknown`으로 남깁니다. extras/dev 그룹은
명시적으로 선택합니다. pylock은 명세의 `default-groups`를 기본으로 사용하며,
명시한 그룹 선택은 이를 대체합니다. Python API의 `python_groups=[]`는 기본 그룹도 제외합니다.
원본 Marker, optional, 그룹 및 의존 조건은 Lock 레코드에 보존합니다.
Pipfile.lock에 없는 전이 의존성 간선을 임의로 생성하지 않습니다.

### 버전 결정과 충돌 정책

검증된 Lock의 버전은 `version_status=confirmed`, `version_evidence.kind=lock_file`로 구분하며
PyPI의 추정 버전 근거로 덮지 않습니다. 이름이 같아도 버전·source가 다른 패키지는
무조건 합치지 않습니다. 버전을 확정할 수 없는 레코드는 `unresolved`입니다.

선언·constraints와의 충돌, 여러 Lock 형식, 중첩된 모호한 레코드는 진단하고 해당 프로젝트의
활성 그래프를 확정하지 않습니다. 후보 버전과 원본 Lock 목록은 별도로 남깁니다.
Lock 없는 프로젝트는 기존 PyPI 후보 조회 및 `estimated`/`unresolved` 정책을 유지합니다.

`compatible`는 정적 선언·간선 조건과의 호환성 확인입니다. 설치 검증을 뜻하지 않습니다.
Poetry 선언 hash 외에 전체 uv/Pipenv freshness를 증명하지 않으며 `freshness_status`에
확인 범위를 표시합니다. 비활성 레코드와 비공개 source를 공개 PyPI 패키지로 취약점 조회하지
않습니다. 미평가 상태는 취약점 없음과 구분해야 합니다.

## 실행

검증 환경은 Python 3.14 및 JDK 17입니다. 의존성 설치에는 네트워크가 필요합니다.

```text
python -m pip install -r ci/requirements.txt
```

기존 Java exporter를 컴파일하려면:

```text
javac --release 17 -encoding UTF-8 -sourcepath src/main/java -d target/classes src/main/java/com/bomerang/JsonDependencyExporter.java
```

프로젝트 분석 예:

```text
python -B integrated_parser.py PROJECT_DIR
python -B integrated_parser.py PROJECT_DIR --python-extra web --python-group dev
python -B integrated_parser.py PROJECT_DIR --python-marker-environment target-env.json
python -B integrated_parser.py PROJECT_DIR --security-output OUTPUT_DIR --cyclonedx
```

`target-env.json` 예:

```json
{"python_version":"3.12","python_full_version":"3.12.0","sys_platform":"linux"}
```

명시 환경 옵션은 Lock 분석에 적용됩니다. Lock 없는 기존 경로는 기존 호스트 Marker 정책을
유지합니다. `--security-output`은 기존 OSV/NVD 파이프라인을 사용하므로 외부 조회가 발생할 수 있습니다.
CycloneDX는 활성 그래프를 변환하고 Lock 근거를 부가 properties로 전달합니다.

## 검증

```text
python -B ci/run_checks.py --output test-results/verification
python -B ci/evaluate_lock_gold.py --output test-results/lock-gold.json
```

전체 runner 출력 경로는 새 디렉터리여야 합니다. 테스트는 임시 복사본에서 Java를 컴파일하고
현재 작업 폴더의 `target/classes` 해시를 보존하는지 확인합니다.

PEP 751을 포함한 최종 전체 회귀 결과는 **694 PASS / 0 FAIL / 0 SKIP**입니다.
이전 Lock 정밀 검토의 627개 시나리오와 신규 pylock 67개를 포함합니다.
6개 수동 Gold 사례와 동일 소스의 Syft 재비교 방법·수치는
[Lock 정확도 검증 보고서](docs/python-lock-validation.md)에 정리했습니다.
전체 테스트 구성과 Actions 실행 방법은 [CI README](ci/README.md)를 참고하세요.
PEP 751의 정적 지원 범위, 수동 Gold 및 실제 pip 생성 샘플 검증은
[pylock 최종 검증 보고서](docs/python-pylock-validation.md)에 정리했습니다.

## 한계와 후속 연동

uv revision 4/5, 모든 Poetry 복합 제약과 직접 URL/VCS 선언 연결,
도구 전체 solver 의미 및 wheel/build/설치 호환성은 지원·검증 범위에 포함되지 않습니다.
소규모 Gold의 높은 일치율이나 Syft와의 집합 일치를 전체 생태계 정확도로 일반화하지 않습니다.
PEP 751은 정적 감사 범위로 지원합니다. 휠 호환성 선택, artifact 다운로드·hash 검증,
VCS checkout·빌드·설치 및 attestation 검증은 수행하지 않습니다. 알려지지 않은 1.x minor는
경고와 함께 inventory만 보존하고 활성화를 확정하지 않으며, 미지원 major는 오류로 기록합니다.
pylock에 명시되지 않은 버전·간선을 추가하지 않습니다. `index` 없는 artifact는 공개 PyPI로
추정하지 않으므로 기존 보안 정책에 따라 조회가 보류될 수 있습니다.

현재 저장소의 검증 범위는 폴더 분석·JSON·SBOM 파이프라인입니다. 실제 FastAPI/ZIP 업로드와
AWS 서버 연동은 미검증이며, 업로드 보안·환경 옵션 전달·활성 목록의 취약점 분석을
서버 저장소와 staging에서 별도로 확인해야 합니다.

## Python 파서 신규 기능 개발 동결

PEP 751 지원을 마지막 신규 기능으로 확정하고 Python 파서의 기능 개발을 종료합니다.
최종 지원 대상은 기존 `requirements.txt`, `pyproject.toml`/Poetry 선언 및 constraints 참조,
`uv.lock`, `poetry.lock`, `Pipfile.lock`, `pylock.toml`과 `pylock.<name>.toml`입니다.
`Pipfile`은 인접 `Pipfile.lock`과 연결하는 선언으로 처리합니다.
각 형식의 지원 버전과 정적 분석 한계는 위 표 및 검증 보고서를 기준으로 합니다.

- `pdm.lock` 및 기타 Lock 파일 형식의 추가 개발을 하지 않습니다.
- 기존 파서 구조를 불필요하게 변경하지 않습니다.
- 기존 버전 결정 및 취약점 평가 정책을 변경하지 않습니다.
- 이후 변경은 재현된 실제 결함 수정과 통합에 필요한 호환성 수정으로 한정합니다.

FastAPI/ZIP·AWS 검증과 배포는 별도 통합 작업이며, 파서 신규 기능 개발 재개의 근거로
삼지 않습니다. 관련 결과는 [최종 pylock 검증 보고서](docs/python-pylock-validation.md)에 기록합니다.
