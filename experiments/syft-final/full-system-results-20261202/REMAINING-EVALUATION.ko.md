# 남은 평가 과제

|항목|현재 완료 범위|현재 N/A 범위|다음에 필요한 근거·합의|
|---|---|---|---|
|Python 누락률|P02 이름15/버전16의 폐쇄된 선언 범위 P/R/F1=100%,누락0%;P03 직접4이름 양쪽0/4,한정 Recall0/누락100%|전체Python/설치·전이 누락률,일반Precision/F1|모듈·marker·extras·group·환경별 독립 closure/확정 버전·간선 정답|
|Java 누락률|부분 선언과 관찰 이름 집합·미확정 근거 보존|전체Java 누락률/Precision/Recall/F1|parent/BOM/profile/scope별 독립 확정 버전·전이/간선;차단 입력과 parser 평가 분리|
|전체 시스템 탐지 정확도|실행 상태8/5/7 및13개 비교 가능 집합 A800/B981/공통617|전체Precision/Recall/F1·누락률·버전/관계 정확도|완전하고 독립적인 평가 scope;운영 입력 제한과정확도분모 별도|
|CVE 정확도|원본 위치·ID/별칭·상태·DB/조회시점·실패 기록 정리|CVE TP/FP/FN·Precision/Recall/F1|package/version별 영향/비영향 정답,별칭/중복·시점·불확정 판정 합의와전문가 검증|
|처리 시간|기존 정상 표본의중앙값/min/max/표준편차;M04 n3 중앙값200.864초,절전2회차 제외|엄격한 동일 경계 속도우위·실제AWS end-to-end|API/CLI·입력준비·네트워크·DB/캐시·단계경계 합의;새측정은별도승인|
|Requests 미탐지|setup.py 정적 직접4이름과 기존출력 미탐지 대조|전체Requests 누락률,구체적수정안 검증|통합 입력발견/지원계약 확인;setup.py 실행 없이검토|
|Pipenv Lock 충돌|Pipfile.lock+pylock.toml 선택요구 및graph0/Lock85 관찰|설치 활성정답·전체누락률|명시적Lock/group/환경 선택 합의;자동병합/정책변경 금지|
|API 입력 제한|7개저장소/21회413,backend30MiB·3000files·150MiB해제;Nginx20MiB는설정관찰|차단입력 parser정확도·실제AWS 업로드 성공|서비스정책/UX와로컬backend보조실험 구분;우회를홈페이지성공으로간주금지|
|Syft 참조 무결성|J02/M01/M02 각3회미정의ref 반복,공식schema통과·참조실패 분리|원인단정·Grype취약점영향·관계정확도|root/가상노드정체성·변환경로의도,독립컴포넌트/간선/취약점정답|

M03 정상 시간 표본은0, M06은2다. 빈 graph/Lock충돌·실패의짧은시간은 성능우위가 아니다. M04 절전 원본과측정시간은그대로 남아 있다.

구현/지원범위 검토 대상은 Requests 입력 발견과 Retrofit libs.* Gradle 탐지,분석커버리지 진단이다. Pipenv 명시선택과 resolve_maven=false는현재정책/조건,API상한·NVD/OSV 실패·600초는운영/시간예산 조건과구분한다. Syft 현상은관측된기술적제한이며현재증거로도구자체결함이나CVE미탐을단정하지않는다.

현재근거를넘어선전체정확도는계산하지않는다. 새빌드·설치·parser기능·전체시스템재실행·정책변경은이목록을실행하는승인이아니다.
