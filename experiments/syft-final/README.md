# BOMerang 20개 비교실험 준비 공유본

> 후속 자료: [전체 시스템 비교실험 결과와 팀 전달 안내](full-system-results-20261202/README.md). 아래 내용은 기존 준비 단계의 기록입니다.

[TEAM-HANDOFF.md](TEAM-HANDOFF.md)가 팀 전달 문서다. [GROUND-TRUTH-PLAN.md](GROUND-TRUTH-PLAN.md)는 20개별 정답 확보 계획이며 [protocol.md](protocol.md)는 평가 기준이다. `repositories.json/csv`의 20개 전체 SHA·ZIP 해시와 `commands/scopes/<ID>.json`의 포함/제외 파일·선언 해시는 기존 준비 단계 그대로다.

## 확보 상태

|항목|상태|근거|
|---|---|---|
|20개 목록·전체 SHA|완료|repositories.json/csv|
|분석 대상·명령|부분 완료|20개 scope·full-run-plan은 완료; 실제 명령 기록은 P01/J01/M03만 존재|
|두 도구 결과|부분 완료|대표 3개만 생성; 나머지 17개와 3회 반복 결과는 미생성|
|누락률 기준 목록·집계|부분 완료|protocol·부분 독립 선언 존재; 완전 정답 없어 전체 누락률/정확도 N/A|

## 공개 사본과 원본

`raw/pilot-01`과 `raw/pilot-02`의 공개 파일은 과거 실제 도구 출력·실패 기록에서 호스트 절대 경로/이메일 등을 제거한 사본이다. byte 원본은 기존 로컬 실험 폴더에 그대로 보존했다. `PUBLICATION-MANIFEST.json`은 source SHA와 public SHA, 변환 여부를 연결한다. 결과값·시간·종료코드를 새로 생성하지 않았다. 공개 JSON의 raw_sha256은 공개 사본을 가리키고 source_raw_sha256이 있으면 로컬 byte 원본을 가리킨다. 완전 원본은 팀 내부 채널로 별도 전달한다.

전체 제3자 소스·아카이브·가상환경·캐시·Java 빌드 파일·API author/profile 원문은 게시하지 않았다. 선언 원문은 고정 archive에서 복원하며 공개 scope/index의 SHA로 확인한다. GitHub 단일 파일 상한에 가까운 파일은 없고 공유본 전체 크기는 reports/share-files.json에 있다. 대용량 후속 결과는 같은 익명화/해시 정책의 archive를 검토 후 GitHub Release나 팀 저장소에 별도로 보관한다. 이번에 별도 Release를 업로드하지 않았다.

## 검증과 실행 계획

저장소 루트에서 실행한다. Python 3.11 이상 및 기존 BOMerang Python 의존성, 고정 Syft 1.55.0과 Java가 필요하다. 측정 환경의 정확한 버전은 environment.json을 참고한다.

```powershell
python -B experiments/syft-final/scripts/verify.py
python -B experiments/syft-final/scripts/test_compare.py
python -B experiments/syft-final/scripts/test_benchmark.py
python -B experiments/syft-final/scripts/benchmark.py plan --run final-001 --repetitions 3 --timeout 900
```

`plan`은 분석하지 않는다. 전체 실행·재개 명령과 output 구조는 TEAM-HANDOFF.md에 있다. 파일럿 Java class는 수정된 바이너리였으므로 새 checkout의 baseline과 같다고 가정하지 않는다. 같은 소스 커밋의 Java 빌드 기준 확정 후 `--java-classes <directory> --java-manifest <manifest.json>`을 양 run/resume에 동일하게 지정할 수 있다. manifest 형식은 `{"source_commit":"2d5aee09ea464931b02fdcf344d3c68eac68682b","java_classes_hashes":{"target/classes/com/bomerang/Example.class":"<실제 SHA256>"}}`이며 예시 hash를 실제 값으로 간주하지 않는다. class 목록과 빌드 provenance는 팀이 검토한다. runner는 소스/바이너리/입력 불일치 시 중단한다.

`restore.py`는 고정 commit의 공개 archive만 내려받아 ZIP 해시를 확인하고 데이터를 복원한다. upstream 설치·빌드 스크립트를 실행하지 않는다. `runs/<run>/<ID>/rep-N/attempt-N/`에 새 결과를 쓰고 실패/timeout/중단 흔적을 보존한다. 성공한 결과도 해시 검증 후에만 재개 시 생략한다. 온라인 PyPI 응답 고정·cold/warm cache·실행 환경 및 완전 독립 정답은 아직 합의해야 한다. `trace_http.py`는 실환경 검증 전 초안이다.

로컬 파서 비교는 AWS 업로드 제한과 무관하다. 웹 서비스/FastAPI/AWS 검증은 별도이며 이번에 수정하지 않았다. 전체 20개 본실험은 이번 공유 단계에서 실행하지 않았다. `reports/final-report.ko.md`는 이전 준비 단계 기록이며 후속 상태는 TEAM-HANDOFF.md와 reports/preparation-readiness.json을 우선한다. main 병합은 하지 않는다.
