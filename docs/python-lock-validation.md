# Python Lock 파일 검증 결과

검토일: 2026-11-30. Lock 지원 이전 비교 기준 커밋은
`df0ab8c3ce0af21291eb7bfd4050eff953cb5c34`입니다.
이 문서는 구현·정밀 검토 결과를 기록하며, 설치 검증 또는 AWS 배포 승인을 뜻하지 않습니다.

## 정밀 검토에서 수정한 결함

- Poetry 개발 그룹의 기본 활성화, Python caret/tilde 제약의 오판정, 생략된 그룹 Marker와 `*` 처리.
- Pipfile extras 자료형 오류, default/develop 중복 후보, 공개 index/source 연결 및 선언 Python 조건 누락.
- 병합 순서에 따른 Lock 확정 근거의 PyPI 추정값 덮어쓰기.
- 같은 환경에서 충돌하는 복수 버전 활성화와 모호한 중첩 레코드의 중복 활성화.
- 미확정 constraints Marker 무시, 잘못된 requirements 행 누락 및 독립 프로젝트 간 충돌 전파.
- 무효 Lock에서 연결된 선언의 `confirmed` 잔류와 이전 Poetry 생성 버전의 hash 오판정.
- extras 정규화·단일 문자열 처리, 이름 있는 Poetry source 연결, 손상된 nested 필드 진단.
- 원본 optional 조건과 CycloneDX optional scope 손실.

회귀 사례는 `test_python_locks.py` 및 `test_lock_review.py`에 있습니다.
이번 작업은 기존 파서를 확장했으며 Java 파서 구현은 변경하지 않았습니다.

## 독립 수동 Gold

`ci/fixtures/lock-gold/expected.json`에 이름, 버전, 방향 간선, 환경 조건을 수동으로 정의했습니다.
BOMerang 또는 Syft 출력을 정답 생성에 사용하지 않았습니다.

형식별 두 사례로 Linux/Windows, Python 3.11/3.12, optional/dev, 복수 버전,
비선택 패키지, 중복 간선, Pipfile 그룹 중복과 extras/index를 검증했습니다.

| 형식 | 이름 Precision / Recall / F1 | 버전 일치 | 명시 간선 | Marker 조건 판정 |
|---|---|---|---|---|
| uv | 모두 100% | 9/9 | 6/6, FP 0 / FN 0 | 6/6 |
| Poetry | 모두 100% | 7/7 | 5/5, FP 0 / FN 0 | 6/6 |
| Pipfile | 모두 100% | 7/7 | 기대·실제 간선 없음 | 4/4 |

이름+버전 집합의 Precision/Recall/F1도 모두 100%입니다. 버전 일치율은 예상 이름+버전 중
정확히 탐지한 비율이며 누락도 실패로 셉니다. 간선은 `name@version -> name@version` 집합입니다.
Pipfile의 간선은 빈 집합 일치 관례에서 P/R/F1=1이지만 positive-edge 정확도는 N/A이며,
전이 간선을 복원했다는 의미가 아닙니다. Marker 지표는 그룹 선택·root 도달성과 구분한
패키지 환경 predicate를 비교합니다. 알려진 정답에 대한 unknown은 오답으로 셉니다.

검토 전 동일 Gold에서 uv는 통과했지만 Poetry/Pipfile 사례는 위 결함 때문에 그래프가 비어
Recall·F1·버전 일치율이 0%였습니다. Poetry Marker 판정은 4/6, Pipfile은 4/4였습니다.
이는 해당 사례의 재현 결과이며 전체 실제 프로젝트의 기존 정확도가 0%였다는 주장이 아닙니다.
표본은 작으므로 최종 100%를 생태계 전체 정확도로 일반화할 수 없습니다.

[공개용 지표 JSON](lock-validation/gold-results.json)에는 환경 사례와 집계, 입력 fixture 해시,
parser source 해시를 포함했습니다. 개인 절대 경로와 원본 로그는 포함하지 않았습니다.

```text
python -B ci/evaluate_lock_gold.py --output test-results/lock-gold.json
```

## 동일 스냅샷 Syft 재비교

기존 실험과 같은 upstream 소스 스냅샷을 사용했습니다.

| 프로젝트 | 소스 커밋 |
|---|---|
| Flask | `2c1b30d0503cfb064f1cb252e6614a06915a362a` |
| HTTPX | `26d48e0634e6ee9cdc0533996db289ce4b430177` |
| Requests | `0e322af87745eff34caffe4df68456ebc20d9068` |

Syft 1.55.0으로 전체 소스 3개와 Flask `uv.lock` 단독 입력을 새로 스캔했습니다.
파일별 SHA256 전후 비교에서 입력 변경이 없었으며 새 Syft의 이름+버전 집합은 기존 결과와
세 프로젝트 모두 같았습니다. 비교 대상은 `pkg:pypi/` 패키지입니다.

아래 값은 **고유 이름 / 이름+버전 쌍**입니다.

| 프로젝트 | Lock 이전 BOMerang | 현재 활성 그래프 | 현재 전체 관찰 정보¹ | Syft |
|---|---|---|---|---|
| Flask | 21 / 24 | 22 / 28 | 94 / 105 | 94 / 105 |
| HTTPX | 19 / 19 | 19 / 19 | 19 / 19 | 15 / 16 |
| Requests | 1 / 1 | 1 / 1 | 1 / 1 | 2 / 2 |

¹ 활성 그래프와 전체 Lock inventory의 합집합으로 로컬 루트와 다른 환경의 레코드도 포함합니다.
이를 설치된 패키지 또는 모두 활성인 취약점 분석 대상으로 해석하지 않습니다.

Flask의 전체 관찰 정보는 Syft와 **105개 이름+버전 쌍 및 94개 이름이 실제로 같은 집합**이며
양방향 차집합이 비었습니다. 기본 Windows/Python 3.14에서 root Lock만의 활성 외부 패키지는
7개이며 예제 프로젝트를 합친 활성 그래프는 28개입니다.

### Flask Lock 단독 범위

- BOMerang 전체 Lock inventory: **80개 이름 / 84개 이름+버전 쌍**.
- 새 Syft Lock 단독 결과: **80 / 84**.
- 전체 소스 Syft에서 location이 `uv.lock`인 레코드: **80 / 84**.
- 세 집합은 이름 및 이름+버전 기준 모두 동일하고 양방향 차집합이 비었습니다.
- stdlib TOML로 원본 package 레코드에서 읽은 집합과도 일치합니다.
- 로컬 Flask 루트가 포함된 숫자이며 외부 이름만 세면 79개입니다.
- Lock 이전 parser의 단독 범위는 '미지원'입니다. 정확한 빈 inventory로 점수를 주지 않았습니다.
- HTTPX/Requests의 동일 스냅샷에는 대상 Lock이 없어 Lock 단독 범위는 N/A입니다.

### 남은 집합 차이와 해석

HTTPX에는 BOMerang의 버전 미확정 `anyio/certifi/httpcore/idna` 4개가 있습니다.
동일 offline registry fixture에 후보가 없고 원래 선언도 미고정입니다.
Syft만 가진 `trustme@1.1.0`은 Python <3.9 분기입니다. 현재 환경에서는
`trustme@1.2.0`이 활성화되므로 inventory와 환경별 그래프의 범위 차이입니다.
양쪽에 공통인 이름+버전 쌍은 15개입니다.

Requests에서 Syft만 가진 `pytest-httpbin@2.0.0`은 `setup.py` 및
`requirements-dev.txt`에 있습니다. 기존 자동 탐색 범위는 `requirements.txt`와
`pyproject.toml`이며 이번 작업에서 해당 정책을 확장하지 않았습니다.

Lock 이전/이후 BOMerang에는 동일한 제한된 과거 버전 후보와 빈 registry 전이 메타데이터를
사용했습니다. 따라서 이 비교는 통제된 offline 범위 진단이며 실제 PyPI 전체 해석의 성능·Recall
실험이 아닙니다. 단일 실행 시간도 성능 우열로 해석하지 않습니다.
전체 저장소의 완전한 환경별 독립 Gold가 없어 해당 범위의 Precision/Recall/F1과 간선 정확도는
측정하지 않았습니다. **Syft는 정답 데이터가 아닌 비교 대상입니다.**

[공개용 비교 JSON](lock-validation/snapshot-comparison.json)에 실제 이름+버전 목록,
양방향 차집합, 입력 hash, 도구 버전과 시간을 보존했습니다. 경로를 포함하는 실행 명령은
플레이스홀더로 바꿨습니다. 원본 스냅샷·로그·대형 SBOM 및 개인 경로가 든 로컬 산출물은
커밋에 포함하지 않았습니다. 스냅샷 재실험 스크립트와 원본 근거는 로컬 검토 디렉터리에 보존합니다.

## 회귀 검증과 CI

| 독립 pytest 프로세스 | PASS | FAIL / ERROR / SKIP |
|---|---:|---|
| lock-review | 25 | 모두 0 |
| lock-support | 61 | 모두 0 |
| main | 420 | 모두 0 |
| security-review | 95 | 모두 0 |
| legacy-parser | 26 | 모두 0 |
| 합계 | **627** | **모두 0** |

```text
python -B ci/run_checks.py --output test-results/verification
```

Java 임시 컴파일, 기존 Flask 평가, CycloneDX schema·참조 무결성 및 보안/dashboard 산출물
검증도 통과했습니다. 기존 `target/classes` 해시는 유지됐습니다. 독립 프로세스 실행은
레거시 모듈 사본의 이름 충돌을 피하기 위한 기존 테스트 구성입니다.
개인 실험 디렉터리에 보관된 upstream 저장소 테스트까지 무차별 수집한 결과는 아닙니다.
원격 GitHub Actions 결과는 실제 run 링크와 함께 별도로 보고합니다.

## 한계와 서버 후속 검증

uv revision 4/5, PEP 751, 모든 Poetry 복합 문법/직접 URL·VCS 연결, 전체 freshness,
wheel/build/설치 호환성 및 대형 입력 성능은 지원·검증 범위 밖입니다.
여러 Lock 형식과 중첩된 모호한 조건은 임의로 선택하지 않습니다.

FastAPI/ZIP 서버 코드는 현재 검증 저장소에 없어 실제 API·AWS 연동은 미검증입니다.
서버에서 안전한 ZIP 추출·파일 제한을 유지하고 환경/extras/groups를 canonical parser로 전달하며,
취약점 분석에는 활성 graph만 사용하고 unknown/미평가를 안전 판정과 구별해야 합니다.
실제 API 회귀와 AWS staging 검증은 별도 작업입니다. main 병합과 배포는 진행하지 않습니다.
