# 최종 정량 분석 요약

기존 120단계와 M04 추가 1회만 분석했다. 추가 본실험, 기존 정상 측정 재실행, BOMerang 코드·취약점 정책 변경은 없었다. 상세 수치와 실제 패키지 차집합은 FINAL-ANALYSIS.ko.md 및 data/에서 확인한다.

|구분|결과|
|---|---|
|BOMerang 저장소 판정|성공 8 / 부분 성공 5 / 실패 7|
|BOMerang 본실험 60회 판정|성공 26 / 부분 성공 12 / 실패 22|
|Syft·Grype|20개·60회 프로세스 완료. 3개 저장소의 9회 SBOM에 참조 무결성 경고|
|독립 전체 정답|0/20. 전체 Precision·Recall·F1·누락률·CVE 정확도 N/A|
|HTTPX 제한 평가|requirements.txt의 명명된 선언 15이름·16버전키에만 양쪽 P/R/F1=100%, 누락률 0%|
|Requests 제한 평가|setup.py의 독립 정적 직접 선언 4이름에만 양쪽 0/4, Recall 0%, 누락률 100%. Precision/F1 N/A|
|M04 정상 통계|기존 정상 2회+추가1회, n=3. API 중앙값200.864초, min198.560/max210.155, 모표준편차5.012초|
|원본 보존|결과13,367파일·scoped입력75,735파일 해시 오류0|

## 언어 유형별 결과

|유형|전체저장소|A성공|A부분|A실패|양쪽비교가능|비교가능 A이름합|비교가능 B이름합|공통이름합|
|---|---|---|---|---|---|---|---|---|
|Python|5|3|2|0|5|121|181|64|
|Java|5|3|1|1|4|46|54|46|
|Java+Python|10|2|2|6|4|633|746|507|

양쪽 관찰 집합을 비교할 수 있는 13개에서 Maven/PyPI 이름 합은 A 800/B 981이다. 서로 다른 저장소의 동일 패키지를 별도 계수한 값이며, 전체 20개 정확도나 전역 고유 패키지 수가 아니다. API 제한 7개를 A의 누락으로 처리하지 않았다.

## 해석에서 반드시 지킬 사항

- HTTP200/CLI exit0와 분석 범위·산출물 품질은 다르다. Requests·Pipenv·Retrofit은 부분 분석으로 유지했다.
- Pipenv는 활성 graph0이지만 Lock 관찰85행을 보존한다. graph와 전체 관찰 층을 분리한다.
- API 제한7개, 버전 미확정8개, OSV 부분 실패1개, NVD timeout2개 저장소 등 복수 원인을 기록했다. backend600초 timeout은 모듈 import 결함과 구분한다.
- Syft의 미정의 ref는 정확한 target의 존재와 원본 관계를 검토했다. 원인·Grype 영향이 확정되지 않아 도구 자체 결함이나 취약점 누락으로 단정하지 않는다.
- 빈 graph/Lock충돌/413의 짧은 시간은 성능 우위가 아니다. 정상 API·CLI 경계와 온라인 OSV/NVD·고정 warm Grype DB의 조건이 다르다.
- 정상 표본에서 조회시간/API 비율 중앙값은 Flask97.9%, Poetry97.4%, M04 71.3%다. HTTP 호출 합과 클라이언트 대기를 포함한 엔진 시간을 구분했다.
- M04 절전 2회차 원본 API10,278.678초와 결과는 보존하고 정상 통계에서만 제외했다.

## 고정 환경 및 근거

실행 기준 AWS 백업 SHA256은 2633abfa828d1845043ec58f7e6d0de948f94fd62677770df7297e235719f20d다. 실제 FastAPI/backend 경로를 사용한 과거 측정이다. 로컬 Python3.14.3/JDK25와 백업 서버 Python3.12.3/JDK17의 차이를 보존했고 Syft1.55.0/Grype0.121.3은 같은 호스트에서 실행됐다. resolve_maven=false, 익명 온라인 OSV/NVD, 격리 Grype DB warm/auto-update=false 조건이다. DB built2026-12-01T06:28:10Z/schema v6.1.10과 조회 시각은 원본에 있다.

## 주요 자료

- FINAL-ANALYSIS.ko.md: 20개 저장소 종합표·고정 SHA·패키지/취약점/시간·SVG8개
- dashboard.html: 검색·유형/상태 필터·정렬 가능한 로컬 표와 그래프
- CAUSE-ANALYSIS.ko.md / SYFT-REFERENCE-REVIEW.ko.md: 원인·기술적 한계와 근거
- GROUND-TRUTH-REVIEW.ko.md: 저장소별 평가 불가 이유·추가 정답·제한 지표
- TIMING-ANALYSIS.ko.md: 표본 수·중앙값/min/max/표준편차·조회 시간·실패 원본
- VULNERABILITY-HANDOFF.ko.md: 담당자 전달 위치·ID/별칭·버전/활성/조회 상태·추가 정답
- SHARE-FILES.md 및 github-share/SHARE-MANIFEST.json: 공유 후보 목록·크기·SHA

현재 자료는 GitHub 공유 후보 준비 단계다. 인증정보·개인 경로·전체 외부 소스·원본 백업·캐시는 선별 패키지에서 제외했다. 대용량 원본은 약2GB의 조건부 수집 목록만 만들었으며, 개인정보·경로 검토 전 실제 공유나 업로드를 하지 않는다. commit/push/main 병합과 AWS 변경은 수행하지 않았다.
