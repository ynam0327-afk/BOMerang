# 담당자별 전달 자료와 검증 과제

이 문서의 data/와 Markdown은 SHARE_ROOT 기준이다. 실제 runs/reports/inputs는 EXPERIMENT_BASE, private JSONL은 ANALYSIS_ROOT 기준이다. GitHub 자료만 받은 팀원은 raw를 열 수 없다. 데이터 소유자에게 저장소 ID·회차·필요 파일 종류를 요청하고, 검토·비식별화된 별도 데이터 묶음의 읽기 권한을 받아야 한다.

|담당자|먼저 읽을 공유 자료|추가로 필요한 비공개 자료|우선 확인 사항|
|---|---|---|---|
|Python 파서|CAUSE-ANALYSIS, GROUND-TRUTH-REVIEW, data/bounded-scope-metrics.json, P01–P05 차집합|graph/선언/Lock 관찰·정규화 목록·메타데이터 오류·필요 선언 줄/해시|Requests 입력 발견, Pipenv 복수 Lock 선택, marker/extras/groups와 버전·활성 상태|
|Java 파서|CAUSE-ANALYSIS, GROUND-TRUTH-REVIEW, SYFT-REFERENCE-REVIEW|graph/버전 근거·고정 POM/Gradle 선언 근거·명령/종료 기록|Retrofit libs.* alias 범위, parent/BOM/profile/scope, resolve_maven=false 미확정 버전, 독립 전이 정답|
|취약점 분석|VULNERABILITY-HANDOFF, data/source-index.json, data/vulnerability-quantities.json|원본 SBOM 경로/검토된 전달 사본, OSV/NVD 단계·응답, Grype 결과, 세 JSONL|독립 영향/비영향 정답, 정확한 버전, 별칭·중복, DB 시점, 실패/생략/unknown|
|백엔드·프론트엔드|CAUSE-ANALYSIS, TIMING-ANALYSIS, data/execution-cases-121.json|비식별 요청/응답·오류·다운로드 해시·화면 데이터 일관성 근거|HTTP200과 분석 성공 분리, 413/600초 한계, graph/SBOM/대시보드 일관성, 실제 AWS 검증과 구분|

## Python 파서 담당자

P03의 setup.py에 정적으로 명시된 직접 의존성 4개와 기존 출력의 미탐지를 대조한다. setup.py를 실행하지 않는다. 이번 제한 지표는 직접 이름 목록에만 해당하며 전체 전이 누락률이 아니다.

P05는 graph0이어도 Lock 관찰85행을 유지한다. Pipfile.lock·pylock.toml의 명시 선택 요구는 현재 정책이며, 임의 병합·자동 선택을 결함 수정으로 간주하지 않는다. P01/P02/P04와 다중언어 M03/M04/M05/M06에서 선언·Lock·graph layer 및 서로 다른 모듈 pin 충돌을 나눠 본다.

## Java 파서 담당자

J04의 libs.* 버전 카탈로그 참조와 빈 graph를 검토한다. 구체적 바이너리 내부 원인을 확정한 증거는 아직 부족하다. J01/J02/J03의 미확정 버전을 parser 예외와 혼동하지 않는다. Java 원격 해석이 false였던 실험 조건을 유지한 채 결과를 읽는다.

J05 및 API 차단 입력은 parser의 누락률 분모가 아니다. 독립 effective POM/선택 profile·scope 및 전이 버전·간선 정답 확보는 별도 작업이며 현재 외부 Maven/Gradle/wrapper를 실행하지 않는다.

## 취약점 분석 담당자

VULNERABILITY-HANDOFF의 파일 단위 접근 경로를 따른다. case index로 121회를 먼저 구분하고 positive JSONL에 없는 회차를 검사 성공/취약점0으로 단정하지 않는다. graph와 Lock/선언 관찰을 섞어 설치 활성 집합으로 만들지 않는다.

원본-byte 증거는 소유자 로컬에서 SHA로 보존한다. 전달용 사본은 경로/개인정보만 검토 후 변환하며 source SHA와 delivery SHA를 구분한다. 확정 CVE 정확도는 버전·영향 범위의 독립 정답 및 별칭/중복/조회시점 합의 후 판정한다.

## 백엔드·프론트엔드 담당자

HTTP200이면서 빈 graph/Lock 충돌/외부 조회 부분 실패인 결과와 실제 413/502를 구분한다. M03의 source subprocess600초 및 NVD/OSV 실패를 import 경로 결함으로 단정하지 않는다. 과거 단독 parser 파일럿의 adapter 문제와 이번 통합 측정을 혼합하지 않는다.

API·다운로드·데이터 일관성은 로컬 TestClient 기록이다. 실제 AWS/Nginx 경로·브라우저 UX·홈페이지 렌더링 성공을 측정했다는 뜻이 아니다. 운영 서버와 홈페이지 변경/검증 실행은 이번 단계에 포함하지 않는다.

## 전달 요청 양식

담당자가 데이터 소유자에게 역할, 저장소 ID, 원본 회차 또는 M04 추가 회차, 필요한 파일 종류, 필요한 정답 근거 범위를 알려준다. 소유자는 해당 묶음의 사본 검토·해시와 읽기 권한을 확인한다. GitHub 권한과 비공개 데이터 권한은 별개다. 현재 권한 부여나 팀원 메시지 발송은 수행하지 않았다.
