# Python 최종 결함 수정의 지원 경계

복수 Lock 파일을 발견하면 각 문서와 패키지 관찰을 출처별로 보존한다. 동일 PURL도 서로 다른 Lock의 관찰은 합치지 않는다. `multiple_lock_files` 진단과 활성 graph 중단 정책은 유지한다. 각 관찰의 `active_in_graph=false`, `activation_status=unknown`, `lock_validation_status=conflict`는 설치·보안 분석 대상임을 뜻하지 않는다. 문서의 원래 파싱/호환 상태는 `pre_conflict_validation_status`에서 확인한다.

일반 `requirements.txt`·`pyproject.toml` 분석은 현재 Python 프로세스 환경과 기존 extras/groups 기본 정책을 사용한다. 여기에 environment, 비어 있지 않은 extras, 또는 명시한 groups(빈 목록 포함)를 전달하면 `UnsupportedPythonOptionsError`를 발생시킨다. 통합 CLI는 오류를 stderr에 설명하고 exit 2로 끝내며 잘못된 환경의 JSON을 출력하지 않는다. 지원하지 않는 선택을 무시하거나 호스트 환경을 지정 환경처럼 기록하지 않는다.

환경·extras·groups 선택은 Lock으로 연결된 입력에만 지원한다. Lock 프로젝트와 비Lock 프로젝트를 함께 선택한 분석에 이 옵션을 지정하면 전체 요청을 거부한다. 지원되는 프로젝트만 별도로 분석하거나 `--exclude-dir`로 범위를 명확히 선택해야 한다. `groups=None`(기본 선택)과 `groups=[]`(명시적으로 그룹을 비움)은 구분한다.

Lock의 target environment는 정적 marker 조건 평가다. 해당 플랫폼에서 wheel 설치·sdist 빌드·전체 resolver가 성공함을 보장하지 않는다. 비Lock 경로의 PyPI requires_python·wheel tag·전이 marker는 계속 호스트 환경을 사용한다. 이 범위를 교차 플랫폼 설치 지원으로 해석하지 않는다.

`setup.py`는 계속 미지원이다. setup.py만 있는 프로젝트는 `files=[]`, 빈 graph를 반환하므로 완전 분석 성공으로 표시하지 않아야 한다. 사용자 안내에는 지원 파일 목록과 “분석 가능한 선언 없음”을 구별할 필요가 있다. 향후 정적 AST 선언 관찰은 별도 설계 과제이며 외부 setup.py 실행·설치를 추가하지 않는다.

회귀 명령은 `python -B ci/run_checks.py --output <새 폴더>`다. 기존 694개와 신규 `test_python_final_validation.py` 45개를 독립 프로세스로 확인한다. 신규 테스트는 네트워크 없이 고정 입력으로 관찰 보존, 명확한 옵션 거부, 호스트 기본 동작, CycloneDX 참조·보안 대상 경계를 검증한다.
