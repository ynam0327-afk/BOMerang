# 안전한 원본 근거 전달용 압축 구성 제안

이 문서는 압축 구성과 승인 조건이다. ZIP 파일을 생성·업로드하거나 팀원 권한을 부여하지 않았다. 원본 raw에는 개인 경로/연락처가 있을 수 있으므로 현재 공유 후보의 보안 검사 결과를 raw 전체에 적용하지 않는다.

## 제안 묶음

|파일명 패턴|포함 범위|용도|
|---|---|---|
|bomerang-benchmark-context-20261202.zip|121회 case index,20개 고정 SHA/입력 hash,환경·DB·조회시점 allowlist,부분 정답·한계,지표/절전 제외,전달 manifest|모든 담당자의 공통 맥락|
|bomerang-benchmark-ID-cve-core-20261202.zip|ID별3회 양쪽 SBOM/원 JSON,graph,scan/normalized/matched/priority,정규화 package,outcome,lookup metadata,명령/종료 근거의 검토된 사본|취약점·Python·Java 교차 검증|
|bomerang-benchmark-derived-identities-20261202.zip|3개 JSONL의 검토된 사본. 원본 기준 약111MB,압축 크기 미측정|패키지/PURL/버전·활성·조회 상태·별칭 검토|
|bomerang-benchmark-ID-http-evidence-20261202.zip|필요한 OSV/NVD/PyPI 원문 body 사본과 응답 해시·시점 근거|lookup 실패/버전 범위의 추가 증거|
|bomerang-benchmark-ID-diagnostics-20261202.zip|필요한 비식별 API/CLI 오류·stdout/stderr/argv 사본|백엔드·입력 발견·시간 예산 검토|

ID는20개 저장소다. M04 cve-core는 원래3회와 추가 정상1회를 함께 포함하고, 원래2회차 절전 영향/정상 통계 제외를 유지한다. 파일명 날짜는 실험 식별일이며 실제 압축 생성일이나 완료 상태를 뜻하지 않는다.

공유 data/delivery-plan-summary.json에 각 제안 묶음의 원본 파일 수·원본 미압축 bytes를 제공한다. compressed_bytes/archive_sha256/delivery_sha256은 미생성이므로 null이다. 상세 source 파일 allowlist와 SHA는 소유자의 검토 폴더 private/archive-plans에 보관한다.

## 압축 내부 경로

README.md — 범위/버전/실패/누락 파일과 해석
MANIFEST.json — source relative path, source SHA, delivery path/SHA, 변환 여부·규칙·수
TRANSFORMATIONS.json — 원본이 아닌 사본에서만 적용한 경로/개인정보 처리
payload/runs/full-system-01/ID/rep-N/... — 검토된 결과 사본
payload/runs/M04-clean-replacement-01/... — 추가 표본(해당 묶음)
payload/analysis/final-results-01/private/... — 필요한 JSONL 사본(derived 묶음)
context/... — 안전하게 선별한 환경·정답·해시·제외 기준

payload 경로는 원본 relative path와 대응한다. raw JSON 내부의 호스트 경로는 EXTRACT_ROOT/INPUT_ROOT 같은 명확한 placeholder로 바꾸며, 수신자의 실제 위치에 맞춰 루트를 정한다. 기존 source-index는 원본 source SHA를 가리키고 전달 manifest는 사본의 delivery SHA를 가리킨다.

## 공개 전 필수 조건

원본 byte는 변경하지 않는다. 소유자 로컬에 보존하고 source SHA를 유지한다. 사본에서만 개인 절대 경로, 이메일/개인 metadata, credentials·URL userinfo·보안 헤더/비밀값을 검사·제거한다. 암호화는 비식별화의 대체 수단이 아니다.

패키지 이름·생태계·버전·PURL·취약점 ID·별칭·영향 범위·lookup/activation/version 상태·시간·종료 코드는 평가 근거이므로 임의 변경/삭제하지 않는다. 개인정보가 이 필드와 겹치면 자동으로 조용히 지우지 말고 배포를 보류해 판단한다.

원문 body를 바꾸면 source_response_sha256와 delivery_response_sha256을 구분한다. 사본 body에 원본 응답 해시가 그대로 맞는 것처럼 기록하지 않는다. 변환 전후 레코드 수·식별자/버전/취약점/상태·시간의 의미적 일치를 확인한다.

원본 byte가 필요한 검증은 소유자의 승인된 읽기 전용 대조로 진행한다. 아직 검사하지 않은 원본을 공개 저장소에 올리거나 그대로 배포하지 않는다.

## 제외 항목

AWS 전체 백업·환경설정·Nginx/server 설정·인증정보·개인정보, 전체 외부 저장소 source/scoped/input ZIP, venv/cache/빌드·class·실행 파일, 불필요한 그래픽/과거 출력은 넣지 않는다. 독립 선언 근거가 필요하면 꼭 필요한 선언 줄·위치·파일 SHA·공개 고정 커밋을 선별한다.

이 최소 전달 묶음은 raw 결과 검토용이다. scripts/analyze.py가 원래 수행하는 scoped75,735파일 전체 해시 검증까지 재현할 수 있는 완전 입력 백업이 아니다.

## 접근 방법

소유자가 요청한 역할·ID·회차에 한해 검토된 묶음을 승인된 팀 전용 저장소에 두고 읽기 권한과 만료/회수 범위를 관리한다. 링크 전달과 비밀번호/권한 확인은 별도 채널로 한다. 이번 작업에서 업로드·메시지 발송·권한 설정을 수행하지 않았다.
