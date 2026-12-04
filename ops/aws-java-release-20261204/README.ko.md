# AWS 담당자 실행 안내 (2026-12-04)

상태: 배포 준비 및 로컬 검증 완료. GitHub 게시와 AWS 실제 반영은 아직 하지 않았습니다.
기존 안정화 백엔드는 유지하고 Java 컴파일 대상 감지와 Java 소스/클래스, 입력 상한만 갱신합니다.

## 실행

패키지 aws 디렉터리를 서버로 복사한 뒤 기존 앱 소유자 ubuntu 계정으로 실행합니다.
Python3, javac 17 이상, 기존 앱 의존성, 비대화식 sudo 권한이 필요합니다.
기본 경로 /home/ubuntu/bomerang, 서비스 bomerang.service, 활성 Nginx 설정 /etc/nginx/sites-enabled/bomerang을 사용합니다.

```bash
python3 deploy.py --check --profile java-review
python3 deploy.py --apply --profile java-review
python3 run_validation.py --base http://127.0.0.1:8000 --max-zip-files 5000 --nvd
```

--check는 별도 경로에 소스와 클래스 및 계획만 준비하며 운영 파일을 바꾸지 않습니다.
기존 소스 해시와 백엔드 구조가 검토본과 다르면 중단하므로 강제로 우회하지 말고 차이를 확인하세요.
--apply는 백업 후 짧게 서비스를 중단하고 소스/클래스/설정을 반영합니다. 오류 발생 시 이전 파일과 설정으로 복원합니다.
자동 복원 후에도 서비스 상태는 담당자가 확인해야 합니다. 수동 복구용 원본은 출력된 backup 경로에 보존됩니다.

## 입력 제한

|프로필|ZIP 업로드|압축 해제 합계|파일 수|Nginx body|
|---|---:|---:|---:|---:|
|java-review (기본 권장)|30 MiB|150 MiB|5,000|31m|
|full-benchmark|320 MiB|512 MiB|25,000|321m|

J05 실험 입력은 3,029개 파일이므로 기존 3,000개 상한을 넘었습니다. java-review는 해당 입력을 수용합니다.
full-benchmark는 고정된 20개 입력의 용량 조건을 수용하도록 산정했습니다. 이 옵션은 MemAvailable 4 GiB 이상과 디스크 여유 2 GiB 이상일 때만 적용됩니다.
전체 프로필을 쓰려면 두 배포 명령 모두 --profile full-benchmark로 변경하고 검증에도 --max-zip-files 25000을 전달하세요.
기존 timeout은 유지됩니다. 용량 조건 충족은 20개 분석 성공이나 CVE 정확도를 보장하지 않습니다. 웹 화면의 업로드 안내/클라이언트 제한은 별도 확인이 필요합니다.

## 담당자가 돌려줄 자료

출력된 stage 경로의 DEPLOYED.json, 검증 실행 결과와 실패 로그를 공유해 주세요. 비밀키나 환경변수 전체는 공유하지 마세요.
DEPLOYED.json에는 실제 서비스 입력 상한과 간단한 Java API 점검 결과가 기록됩니다.
배포 후 고정 커밋/범위로 J05를 재실행하여 결과를 확인해야 운영 환경 검증을 완료할 수 있습니다.
