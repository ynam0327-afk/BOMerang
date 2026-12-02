# 방법·평가 기준의 재현 범위

이 단계에서는 새 비교실험·parser 실행·전체 시스템 재실행을 하지 않는다. 기존 네 분석 스크립트는 변경하지 않고 참고용으로 보존했다.

## 공개 패키지만으로 가능한 일

SHARE-MANIFEST.json의 파일별 SHA·크기 검증,20개 고정 commit/upstream/input/scope 해시 확인,121회 상태·시간과 집계식 검토,패키지 집합/빈 값과N/A 구분,제한 정답의TP/FP/FN·지표 산술 대조,SVG/HTML 읽기가 가능하다. data/와 지표 scope/evidence를 기준으로 하며 Syft를 정답으로 간주하지 않는다.

이름은 Maven/PyPI의(생태계,정규화 이름),버전은 기존 키와 비어 있지 않은 보고 버전·A확정 버전 일치를 분리한다. graph/Lock/선언과 활성/미확정 상태를 유지한다. 분모가 없는 지표와 불완전 전체 정답은 N/A다.

## 별도 데이터가 있어야 가능한 일

원본 SBOM·OSV/NVD·Grype 검토와 모든 패키지/별칭/lookup 상태는 별도 승인된 전달 사본·manifest가 필요하다. GitHub checkout만으로 원본 경로를 열 수 없다.

scripts/analyze.py의 전체 재집계는 완전한 원래 EXPERIMENT_BASE가 필요하다. inputs/frozen과sealed scoped 전체,실제 upload ZIP,원래 reports와검증파일,원본 CHECKPOINT 등이 입력에 포함돼 있다. 최소 안전 전달 묶음만으로 이 명령이 전부 통과한다고 보장하지 않는다.

scripts/report.py/audit.py/finalize_analysis.py도 선행 분석 산출물·원본 검증 자료·그래프 환경이 필요하다. 출력 경로는 새 디렉터리여야 하며, 완료된 원본 run이나 분석 디렉터리에 다시 쓰지 않는다. 이 공유 검토에서 해당 스크립트들을 재실행하지 않았다.

## 환경과 미완료 조건

기록된 분석 Python은3.14.3, Matplotlib3.11.2, numpy2.5.5다. packaging/Pillow 등 나머지 의존성의 정확한 버전·import 우선순위·wheel hash 고정이 추가로 필요하다. plotting-environment.json은 일부 버전 기록이며 완전한 dependency lock이 아니다.

실험 자체는 AWS 통합본의 고정 해시·archived class,로컬 Python/JDK,mode/security/nvd/resolve_maven 옵션,OSV/NVD 조회 시점과 Grype DB/캐시 조건이 함께 필요하다. 이 공개 패키지는 전체 서비스 코드·비밀 설정·캐시·외부 소스를 배포하는 형태가 아니다. 실제 AWS/브라우저 성공·엄격한 동일 경계 성능은 별도 검증 과제다.

현재 공개 수치 검토와 raw 기반 독립 평가의 자료 전달 준비가 목적이다. 완전한 본실험 재현이나 외부 빌드/설치/업데이트는 이번 승인 범위가 아니다.
