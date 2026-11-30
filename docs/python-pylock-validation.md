# PEP 751 정적 분석 지원 및 최종 검증

작업 기준: main `1444468eb183cc90576c23d29d67ce52f4b930cf`.
작업 브랜치: `feat/python-pylock-support`. 검증일: 2026-11-30.

이 변경은 Python 파서의 마지막 신규 파일 형식 지원으로 한정합니다.
설치 프로그램·패키지 관리자·빌드 시스템 또는 다른 Lock 형식은 추가하지 않습니다.

## 조사와 설계

[PEP 751](https://peps.python.org/pep-0751/)과
[최신 PyPA pylock 명세](https://packaging.python.org/en/latest/specifications/pylock-toml/)를 확인했습니다.
표준의 package 선택은 패키지별 Marker로 정하며, `packages.dependencies`는 선택적인 감사
정보입니다. 이 간선을 사용해 패키지를 설치하거나 활성화하는 resolver를 만들지 않았습니다.

기존 `lock_parser.py`의 선언·constraints 수집, 이름/PURL 생성, 버전 근거, 충돌 진단,
중복 처리, 순환 감지 및 출력 계약을 재사용했습니다. 새 `pylock_parser.py`는 표준의
자료형·source·집합 Marker를 기존 모델에 연결하는 adapter입니다.
기존 uv/Poetry/Pipfile 선택·버전 정책과 Java/취약점 평가 코드는 유지했습니다.

## 구현 범위

| 항목 | 동작 |
|---|---|
| 탐지 | `pylock.toml`, 정규식에 맞는 `pylock.<name>.toml`; 이름에 점을 추가한 형식과 다른 Lock 형식은 추가하지 않음 |
| 버전 | `lock-version="1.0"`; 미지원 major/손상 버전은 오류, 알 수 없는 1.x minor는 경고·inventory 보존 후 활성화 미확정 |
| 패키지 | 이름 정규화, 명시 버전·PURL·근거 보존; 버전 누락은 `unresolved` |
| 환경 | 파일 `environments`의 OR, 파일·패키지 `requires-python`, 패키지 `marker` |
| extras/groups | `extras`, `dependency_groups` 집합 Marker와 `default-groups` |
| 간선 | 명시된 감사 참조를 키별·중첩 키별로 대조; 대상 미확정/누락/중복 진단; 없는 간선은 생성하지 않음 |
| source | index, wheels, sdist, archive, VCS commit, directory 및 원본 source 정보 보존 |
| 메타데이터 | 원본 조건, artifacts/hash, tool 및 attestation 데이터를 보존하고 TOML 날짜를 JSON ISO 값으로 변환 |
| 통합 | 기존 PythonParser·폴더 탐색·통합 그래프·CycloneDX·보안 파이프라인 |

패키지 버전을 wheel 파일명, VCS commit, 선언 범위 또는 PyPI 조회로 추측하지 않습니다.
source tree의 안정적 버전을 임의로 확정하지 않습니다. VCS/directory 레코드에 표준이
허용하지 않는 안정 버전이 함께 있으면 진단합니다.

`index`가 있으면 기존 registry source 모델을 사용합니다. 없는 경우 artifact 위치를
공개 PyPI로 추정하지 않고 compact source fingerprint와 전체 원본 evidence를 보존합니다.
서로 다른 source/버전은 임의로 합치지 않습니다. 동일 레코드는 중복 노드를 만들지 않고
원본 record 위치 목록을 보존합니다. 동시에 활성인 모호한 대체 레코드는 충돌로 보류합니다.

## 선택 환경과 기존 선언 결합

`dependencies`는 선택 환경의 검증된 활성 그래프이며, `lock_packages`는 비활성·unknown을
포함한 inventory입니다. pylock은 flat 선택이므로 간선이 없거나 선언 파일에 직접 등장하지
않아도 Marker가 참인 레코드는 유지합니다. 명시 간선은 비활성 레코드를 활성화하지 않습니다.

기본 Marker 환경은 기존과 동일하게 현재 프로세스입니다. 명시한 부분 환경의 필요한 변수가
없으면 호스트 값을 채우지 않고 unknown으로 남깁니다. 같은 이름의 활성 레코드와 unknown
대체 레코드가 함께 있으면 확정 선택을 보류합니다.

pylock의 그룹 인자를 생략하면 `default-groups`를 사용합니다. 명시한 그룹은 기본 그룹을
대체하며, Python API의 `python_groups=[]`/`groups=[]`는 그룹을 모두 제외합니다.
기존 다른 Lock 파일은 그룹 생략 시 기존 정책을 그대로 사용합니다.
기본 그룹이 제외된 pylock 환경에 선언 파일의 기본 runtime 패키지를 다시 강제하지 않습니다.

```text
python -B integrated_parser.py PROJECT_DIR
python -B integrated_parser.py PROJECT_DIR --python-extra web --python-group dev
python -B integrated_parser.py PROJECT_DIR --python-marker-environment target-env.json
```

같은 폴더에 pylock·다른 Lock 또는 여러 named pylock이 있으면 기존 다중 Lock 보류 정책을
유지합니다. 임의로 서비스별 파일을 선택하지 않습니다. 명시적인 파일 분석은
`PythonParser(...).parse("pylock.production.toml")` 또는 `parse_lock_project`로 가능합니다.

pylock에는 프로젝트 직접 의존성 목록이 항상 있는 것이 아니므로 선언으로 확인되지 않은
직접/전이 구분·project root 깊이를 발명하지 않습니다. 정확한 그룹 조건은 원본 Marker와
`requirement_contexts`의 선택 컨텍스트로 보존합니다.

## 수동 정답 기반 정확도

입력과 정답은 `ci/fixtures/pylock-gold`에 수동 작성했습니다. 파서 출력을 정답으로 사용하지
않았습니다. Linux/Windows, Python 3.11/3.12, 기본 그룹, explicit dev/빈 그룹,
web/speed 조합, 미확정 OS 및 지원하지 않는 OS의 8개 사례입니다.

| 지표 | 결과 |
|---|---:|
| 패키지명 Precision / Recall / F1 | 모두 100% — TP 18, FP 0, FN 0 |
| 이름+버전 identity P/R/F1 | 모두 100% — TP 18, FP 0, FN 0 |
| 확정 가능한 버전 일치 | 17 / 17 |
| 명시 간선 P/R/F1 | 모두 100% — TP 13, FP 0, FN 0 |
| 알려진 Marker 조건 판정 | 68 / 68 |
| unknown 조건 보존 | 4 / 4 |
| 버전 미확정 유지 | 1 / 1 |

버전 일치율의 분모에는 명시적으로 알려진 버전만 넣었습니다. unknown 버전을 맞힌 것을
확정 버전 정확도에 포함하지 않습니다. Marker 지표는 파일 환경과 Python 조건까지 합친
predicate이며, unknown 처리는 별도로 측정합니다. 간선은 활성 레코드 사이의 명시적 방향
참조입니다. 빈 집합끼리의 일치는 1로 정하되 positive 간선은 총 13개를 별도로 검증했습니다.
작은 표본의 100%는 전체 생태계나 설치 성공률을 의미하지 않습니다.

```text
python -B ci/evaluate_pylock_gold.py --output test-results/pylock-gold.json
```

[지표 JSON](pylock-validation/gold-results.json)에 사례별 결과, 입력 및 구현 source hash를 보존했습니다.

## 실제 도구 생성 샘플

설치된 **pip 26.2.1**의 `pip lock`으로 두 개의 inert wheel을 실제 잠갔습니다.
`--no-index --only-binary=:all:`과 localhost wheel fixture만 사용했고 설치·빌드 hook·외부
서비스는 사용하지 않았습니다. wheel RECORD와 전체 파일 hash를 기록했습니다.
개인 절대 경로를 남기지 않도록 sample source URL은 loopback 주소입니다.

- `ci/fixtures/pylock-generated/pylock.toml`: 실제 pip 출력 원본.
- `provenance.json`: 도구 버전·명령·Lock/wheel SHA256 및 생성 조건.
- `wheels/`: 고정된 두 테스트 입력.
- `create_sample.py`: 샘플 재생성용 fixture helper이며 제품 파서가 호출하지 않음.

분석 결과는 `pylock-fixture-app@1.0`, `pylock-fixture-leaf@2.0` 두 개 모두 정확히 일치했습니다.
app wheel 메타데이터에 의존성이 있어도 pip 출력 pylock에는 간선이 없으므로 간선을 추가하지
않았습니다. CI는 캡처된 파일과 hash를 검사하며 pip 실행이나 URL 접속을 하지 않습니다.
이 샘플은 실제 pip writer 검증이며 모든 도구의 pylock 변형이나 실제 PyPI 전체 closure의
정답 평가를 대신하지 않습니다.

첫 Ubuntu CI에서는 Git이 pip 원본 샘플의 CRLF를 LF로 정규화해 provenance hash 검증이
실패했습니다(693 PASS / 1 FAIL). `.gitattributes`에서 해당 byte-pinned 입력의 원본 바이트를
보존하도록 호환성을 수정했습니다. 기존 provenance hash와 검증 assertion은 유지하며,
테스트를 삭제·건너뛰거나 기대값을 완화하지 않습니다. 이 수정은 파서·버전·취약점 정책을
바꾸지 않습니다. 최종 성공 여부는 호환성 수정 이후 커밋의 CI 결과를 기준으로 확인합니다.

## 전체 회귀 결과

```text
python -B ci/run_checks.py --output test-results/pylock-final-verification
```

| 독립 pytest 프로세스 | PASS | FAIL / ERROR / SKIP |
|---|---:|---|
| pylock | 67 | 모두 0 |
| lock-review | 25 | 모두 0 |
| lock-support | 61 | 모두 0 |
| main | 420 | 모두 0 |
| security-review | 95 | 모두 0 |
| legacy-parser | 26 | 모두 0 |
| 합계 | **694** | **모두 0** |

기존 627개 시나리오를 포함합니다. 기존의 'pylock 미지원' 테스트 한 개는 동일한 손상 입력에
대한 필수 header 진단으로 의미를 갱신했습니다. 테스트를 삭제하거나 건너뛰지 않았습니다.
처음 전체 실행에서 발견한 동일 레코드의 내부 record 번호 중복 문제를 수정하고 최종 전체
실행을 다시 통과했습니다. Java 임시 컴파일, 기존 Flask 평가, 통합 보안/dashboard 산출물,
CycloneDX schema·참조 무결성도 통과했습니다. 원래 `target/classes` hash는 유지됐습니다.

비활성·unknown·버전 미확정·비공개 source가 공개 PyPI 조회 및 위험 점수에 들어가지 않는
회귀를 포함했습니다. Java 파서와 기존 취약점 평가 정책은 수정하지 않았습니다.

## 변경 파일

- `python-parser/pylock_parser.py`, `python-parser/lock_parser.py`, `python-parser/python_parser.py`
- `python-security-integration/python_security_adapter.py`, `integrated_parser.py`, `cyclonedx_converter.py`
- `test_python_pylock.py`, 기존 `test_python_locks.py`의 pylock 진단 사례
- `ci/evaluate_pylock_gold.py`, `ci/run_checks.py`
- `ci/fixtures/pylock-gold/{pylock.toml,expected.json}`
- `ci/fixtures/pylock-generated/{create_sample.py,pylock.toml,provenance.json,wheels/*.whl}`
- `README.md`, `ci/README.md`, 본 문서 및 `docs/pylock-validation/gold-results.json`
- `.gitattributes`: 실제 pip 생성 fixture의 byte-pinned provenance를 checkout 간 보존

기존 사용자 변경 파일 7개와 미추적 작업물 2,918개는 보존 대상이며 기능 커밋에서 제외합니다.
이전 검증 보고서는 역사적 결과로 보존하며 본 문서가 PEP 751 지원 현황을 추가합니다.
GitHub 반영은 검증된 트리만 선별하고, 기능 브랜치와 PR 검증을 통과한 뒤 일반 병합 절차로
진행합니다. 병합 후에는 최종 main 커밋을 다시 검증합니다. AWS 배포는 이 절차에 포함하지 않습니다.

## 한계와 개발 종료 판단

지원하는 것은 PEP 751 1.0의 **SBOM·취약점 분석을 위한 정적 evidence**입니다.
artifact 다운로드·hash 대조, wheel ABI/platform 선택, VCS checkout, 로컬 source 읽기,
빌드·설치·attestation 검증·전체 freshness 증명은 수행하지 않습니다.
미지원 minor는 inventory 보존 후 활성화를 보류합니다. 도구별 임의 extension은 보존·경고하며
그 의미를 추측하지 않습니다. 부분 환경은 보수적으로 unknown이 될 수 있습니다.

명시적인 공개 `index`가 없는 artifact는 기존 보안 정책상 공개 PyPI로 추정하지 않습니다.
따라서 버전이 알려져 있어도 취약점 조회가 보류될 수 있으며, 이를 '취약점 없음'으로 표시하면
안 됩니다. 실제 OSV/NVD 서비스, FastAPI/ZIP, AWS 및 대규모 입력 성능은 이번 검증 범위 밖입니다.
원격 GitHub Actions의 실행 여부와 최종 결과는 해당 커밋의 Actions run 및 PR check에서
확인합니다. 이 문서의 수치는 로컬 전체 회귀와 명시한 fixture 검증 결과입니다.

요청한 정적 분석 범위에서 PEP 751을 마지막 신규 기능으로 확정하고 Python 파서 기능 개발을
동결합니다. `pdm.lock` 및 다른 Lock 형식을 추가하지 않으며, 불필요한 구조 변경과 기존 버전
결정·취약점 평가 정책 변경도 하지 않습니다. 이후 파서 변경은 재현된 실제 결함과 통합에
필요한 호환성 수정만 허용합니다. 통합 검증·배포는 별도 승인 작업으로 구분하며 추가 파일
형식이나 설치 기능 개발을 후속 과제로 요구하지 않습니다.
