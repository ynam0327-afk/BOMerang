# 브랜치·커밋·팀 접근 계획 — 실행 전 검토안

현재 준비 브랜치 experiment/syft-final-preparation의 로컬 HEAD는 f10dfd69ec93fd39e1bce022a250831edfa3b89e다.20개목록·scope와해시는이번결과의동결입력과일치했다.

예정 새 브랜치: experiment/full-system-results-sharing
기반: experiment/syft-final-preparation의 위 고정커밋
예정 폴더: experiments/syft-final/full-system-results-20261202/
예정 커밋 메시지: docs: share full-system SBOM benchmark results and team handoff

새 격리 worktree/checkout에서만 위 폴더로 이 검토 사본을 복사하는 방식을 제안한다. 기존 main과 preparation브랜치, parser소스·class 및 기존 사용자 변경은 건드리지 않는다. 현재 새 branch/worktree를 만들거나 파일을 Git에 stage하지 않았다.

연결 변경안은 preparation의 experiments/syft-final/README.md 상단에 full-system-results-20261202/README.md 링크를 추가하는 문서 패치뿐이다. 과거 준비기록은삭제하지 않는다. 소유자 검토 폴더의 preparation-readme-link.patch에 실제 기반커밋 내용에 맞춘패치를 준비했고 아직 적용하지 않았다.

승인 이후 검토할 diff는 결과 폴더와위README 한곳으로한정한다. 전체작업트리를 add하지 않는다. parser/target/classes/운영설정/다른사용자파일이 diff에포함되면게시를보류한다. main병합은별도범위이며자동진행하지않는다.

## 팀원 접근

게시 승인과push가끝난뒤 팀원은 GitHub에서예정브랜치의 결과README를읽거나별도checkout한다. 고정준비커밋README와scope 링크는로컬Git객체에서존재확인했으나원격웹응답과팀계정read권한은미검증이다. 저장소소유자가공개/비공개설정과각계정read권한을확인해야한다.

GitHub의Markdown/SVG는미리보기용이다. dashboard.html은해당폴더를내려받아로컬브라우저로연다. static GitHub파일보기나원본run경로만으로대화형표·raw데이터권한이생기는것은아니다.

취약점팀의raw는GitHub와분리한다. 요청ID/회차의검토된사본을승인된내부저장소에두고별도권한을관리한다. SAFE-DATA-DELIVERY와TEAM-ROLES를따른다.

현재완료: 후보내용·해시·고정입력·내부링크검토,담당자안내와안전전달구성,선별목록과패치준비.
현재미수행: 원본ZIP생성/업로드·팀권한부여·branch생성·commit·push·main병합·AWS변경.
