# BOMerang 전체 시스템 결과 — 팀 공유 검토본

[정량 요약](RESULTS-SUMMARY.ko.md) · [20개 정밀 보고서](FINAL-ANALYSIS.ko.md) · [로컬 비교표·그래프](dashboard.html)

이 폴더는 기존 65개 후보를 보존한 뒤 문서·접근 안내·검토 메타데이터를 보완한 사본이다. 121회 실험 결과와 기존 집계·정책은 바꾸지 않았다. 새 실험·파서 변경·전체 시스템 재실행·Git 쓰기는 수행하지 않았다.

- [최종 공유 검토](PUBLICATION-REVIEW.ko.md)
- [담당자별 자료와 확인 사항](TEAM-ROLES.ko.md)
- [안전한 데이터 전달·압축 구성](SAFE-DATA-DELIVERY.ko.md)
- [취약점 담당자 접근 안내](VULNERABILITY-HANDOFF.ko.md)
- [남은 9개 평가 과제](REMAINING-EVALUATION.ko.md)
- [브랜치·커밋·접근 계획](GITHUB-SHARING-PLAN.ko.md)
- [재현 범위와 필요한 입력](ANALYSIS-REPRODUCE.md)
- [원인](CAUSE-ANALYSIS.ko.md) · [시간](TIMING-ANALYSIS.ko.md) · [정답 범위](GROUND-TRUTH-REVIEW.ko.md) · [Syft 참조](SYFT-REFERENCE-REVIEW.ko.md)
- [파일 목록](SHARE-FILES.md) · [파일별 SHA-256](SHARE-MANIFEST.json)

## 경로를 읽는 방법

SHARE_ROOT는 이 README가 있는 폴더다. data/, figures/, scripts/ 및 이 폴더의 Markdown·HTML만 GitHub 후보에 포함된다.

EXPERIMENT_BASE는 소유자가 보존 중인 기존 실험 폴더다. source-index의 runs/, reports/, inputs/는 이 비공개 루트를 기준으로 한다. 이 경로를 SHARE_ROOT에 붙여 열 수 없다.

ANALYSIS_ROOT는 EXPERIMENT_BASE/analysis/final-results-01이다. private/*.jsonl은 이 비공개 분석 루트에 있으며 GitHub 후보에 없다. 원본 SBOM·OSV/NVD·Grype 출력과 전체 정규화 목록은 별도 승인된 안전한 전달이 필요하다. 아래 SAFE-DATA-DELIVERY와 담당자 안내를 따른다.

[기존 준비 커밋의 README](https://github.com/ynam0327-afk/BOMerang/blob/f10dfd69ec93fd39e1bce022a250831edfa3b89e/experiments/syft-final/README.md)는 과거 준비 기록이다. 해당 커밋과 20개 scope 파일의 존재를 로컬 Git 객체에서 확인했다. 원격 GitHub 링크와 팀 계정 권한은 미검증이다.

GitHub에서는 Markdown·SVG를 읽고, dashboard.html은 내려받아 로컬 브라우저로 연다. GitHub 파일 미리보기가 HTML의 대화형 실행을 제공한다고 가정하지 않는다. GitHub 후보만으로 원본 데이터에 접근하거나 전체 분석 스크립트를 독립 재현할 수는 없다.

확인 후 예정 브랜치에 선별 반영하며, 현재 commit·push·main 병합·원본 업로드는 하지 않았다.
