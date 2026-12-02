# 독립 정답과 정확도 산출 범위

20개전체closure/환경완전 정답없음. 기존partial complete=false/scope_approved=false를승격하지않았다. 아래추가정적검증은한정된필드/파일선언관찰에만완전하다.

|범위|도구|이름TP/FP/FN|이름·버전TP/FP/FN|Precision|Recall|F1|누락률|
|---|---|---|---|---|---|---|---|
|complete lexical named exact-pin declarations in root requirements.txt; all markers observed, editable self reference excluded; not installed/active/transitive truth|bomerang|(15, 0, 0)|(16, 0, 0)|1.000|1.000|1.000|0.000|
|complete lexical named exact-pin declarations in root requirements.txt; all markers observed, editable self reference excluded; not installed/active/transitive truth|syft|(15, 0, 0)|(16, 0, 0)|1.000|1.000|1.000|0.000|

P03의 정적 install_requires 직접 의존성 4개 중 양쪽에서 0개가 관찰됐다. 이 네 선언에 한정한 Recall은 0%, 누락률은 100%이며 Precision/F1 및 버전 지표는 N/A다. AST를 정적으로 읽었으며 setup.py는 실행하지 않았다.

## P01 pallets/flask

기존 선언 행 32 / 독립 양성 이름 27 / literal pin 행 0 / Lock 후보: uv.lock
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: uv export/lock inspection + wheel METADATA
기술제약: uv.lock 전체 관찰과 marker/extras별 선택; pyproject의 범위 선언을 설치 버전으로 간주하지 않음
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## P02 encode/httpx

기존 선언 행 28 / 독립 양성 이름 27 / literal pin 행 16 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: pip wheel-only dry-run/report; optional extras separately
기술제약: requirements는 도구/개발 pin과 runtime 선언을 분리; runtime 범위 버전은 독립 resolver 필요
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: P02 lexical requirements named declarations (15 names / 16 exact pins)

## P03 psf/requests

기존 선언 행 6 / 독립 양성 이름 6 / literal pin 행 1 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: static setup.py review + pip wheel-only dry-run/report
기술제약: 동적 setup.py 실행 금지; runtime range와 requirements-dev pin 구분
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: P03 four static install_requires names; recall-only

## P04 python-poetry/poetry

기존 선언 행 34 / 독립 양성 이름 33 / literal pin 행 1 / Lock 후보: poetry.lock
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Poetry lock inspection/show/export + wheel METADATA
기술제약: Poetry 자체 프로젝트와 fixture 분리; multiple dependency groups/markers
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## P05 pypa/pipenv

기존 선언 행 19 / 독립 양성 이름 19 / literal pin 행 1 / Lock 후보: Pipfile.lock, pylock.toml
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Pipenv/Pipfile.lock and pylock static review
기술제약: 동일 프로젝트 다중 lock 충돌·source·marker 검토; vendor/self metadata 구분
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## J01 spring-projects/spring-petclinic

기존 선언 행 22 / 독립 양성 이름 22 / literal pin 행 0 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven dependency tree/effective POM; Gradle separately
기술제약: Boot parent/BOM 관리 버전, DB profile; Maven과 Gradle 결과를 별도 환경으로 취급
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## J02 apache/commons-lang

기존 선언 행 7 / 독립 양성 이름 7 / literal pin 행 1 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven dependency tree/effective POM
기술제약: parent·profile과 optional/test/provided scope를 구분
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## J03 google/guava

기존 선언 행 57 / 독립 양성 이름 17 / literal pin 행 0 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven reactor tree/effective POM
기술제약: JRE/Android 트리를 구분; reactor local artifacts·dependencyManagement 필요
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## J04 square/retrofit

기존 선언 행 0 / 독립 양성 이름 0 / literal pin 행 0 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle dependencies/dependencyInsight
기술제약: 동적 Groovy·version property·Android·buildSrc·다중 configuration; 정답 JSON extractor 추가 필요
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## J05 spring-projects/spring-security

기존 선언 행 0 / 독립 양성 이름 0 / literal pin 행 0 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle dependencies/dependencyInsight
기술제약: BOM·version catalog·buildSrc·통합시험 모듈·configuration별 정답 필요
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M01 apache/flink

기존 선언 행 1271 / 독립 양성 이름 308 / literal pin 행 46 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven + static Python setup.py + wheel-only resolver
기술제약: PyFlink setup.py 동적 변수와 내부 flink-libraries; 다중 Java module/profile, native/OS wheel 제약
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M02 apache/beam

기존 선언 행 74 / 독립 양성 이름 56 / literal pin 행 26 / Lock 후보: .test-infra/mock-apis/poetry.lock
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle + static Python setup.py + wheel-only resolver
기술제약: Beam Python extras·native wheel·cross-language artifact와 Java configuration을 분리
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M03 GoogleCloudPlatform/microservices-demo

기존 선언 행 210 / 독립 양성 이름 118 / literal pin 행 210 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle + per-service pip wheel-only dry-run/report
기술제약: 해시가 있는 생성 requirements는 서비스별 lock 성격의 증거; 서비스 간 버전 합집합은 설치 정답 아님
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M04 open-telemetry/opentelemetry-demo

기존 선언 행 559 / 독립 양성 이름 243 / literal pin 행 557 / Lock 후보: src/ad/gradle.lockfile, src/fraud-detection/gradle.lockfile, src/recommendation/gradle.lockfile
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle/Kotlin DSL + per-service Python requirements
기술제약: 서비스별 pin·hash·requirements.in 관계; Java BOM/Gradle lock은 각 configuration별 검증
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M05 apache/sedona

기존 선언 행 263 / 독립 양성 이름 114 / literal pin 행 41 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven + Python pyproject resolver
기술제약: Spark/Flink/Snowflake variant와 platform/native wheel·extras 구분
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M06 apache/flink-statefun

기존 선언 행 141 / 독립 양성 이름 52 / literal pin 행 8 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven + static statefun Python setup.py resolver
기술제약: 오래된 Java 8/Python SDK·protobuf <4 호환 wheel; E2E와 제품 SDK 분리
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M07 apache/spark

기존 선언 행 973 / 독립 양성 이름 315 / literal pin 행 50 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven reactor + packaging별 Python resolver
기술제약: Java 21 선언; classic/connect/client 패키지를 구분, 대규모 reactor·OS/ABI 제약
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M08 feast-dev/feast

기존 선언 행 242 / 독립 양성 이름 199 / literal pin 행 44 / Lock 후보: 
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven java reactor + Python pyproject resolver
기술제약: Feast extras/provider별 종속성이 크게 다름; runtime server와 SDK 환경 분리
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M09 datahub-project/datahub

기존 선언 행 1444 / 독립 양성 이름 234 / literal pin 행 152 / Lock 후보: datahub-frontend/gradle.lockfile, datahub-graphql-core/gradle.lockfile, datahub-upgrade/gradle.lockfile, datahub-web-react/gradle.lockfile, docker/datahub-gms-onnx/gradle.lockfile, docker/datahub-ingestion-base/gradle.lockfile, docker/datahub-ingestion/gradle.lockfile, docker/datahub-upgrade-onnx/gradle.lockfile, docker/gradle.lockfile, docker/postgres/gradle.lockfile, entity-registry/custom-test-model/gradle.lockfile, entity-registry/gradle.lockfile, ingestion-scheduler/gradle.lockfile, li-utils/gradle.lockfile, metadata-auth/auth-api/gradle.lockfile, metadata-dao-impl/kafka-producer/gradle.lockfile, metadata-events/mxe-avro/gradle.lockfile, metadata-events/mxe-registration/gradle.lockfile, metadata-events/mxe-schemas/gradle.lockfile, metadata-events/mxe-utils-avro/gradle.lockfile, metadata-ingestion/uv.lock, metadata-integration/java/acryl-spark-lineage/gradle.lockfile, metadata-integration/java/custom-plugin-lib/gradle.lockfile, metadata-integration/java/datahub-client/gradle.lockfile, metadata-integration/java/datahub-event/gradle.lockfile, metadata-integration/java/datahub-protobuf/gradle.lockfile, metadata-integration/java/datahub-schematron/cli/gradle.lockfile, metadata-integration/java/datahub-schematron/lib/gradle.lockfile, metadata-integration/java/openlineage-converter/gradle.lockfile, metadata-io/gradle.lockfile, metadata-io/metadata-io-api/gradle.lockfile, metadata-jobs/common/gradle.lockfile, metadata-jobs/mae-consumer-job/gradle.lockfile, metadata-jobs/mae-consumer/gradle.lockfile, metadata-jobs/mce-consumer-job/gradle.lockfile, metadata-jobs/mce-consumer/gradle.lockfile, metadata-jobs/pe-consumer/gradle.lockfile, metadata-models-custom/gradle.lockfile, metadata-models-validator/gradle.lockfile, metadata-models/gradle.lockfile, metadata-operation-context/gradle.lockfile, metadata-service/auth-config/gradle.lockfile, metadata-service/auth-filter/gradle.lockfile, metadata-service/auth-impl/gradle.lockfile, metadata-service/auth-servlet-impl/gradle.lockfile, metadata-service/configuration/gradle.lockfile, metadata-service/events-service/gradle.lockfile, metadata-service/factories/gradle.lockfile, metadata-service/graphql-servlet-impl/gradle.lockfile, metadata-service/iceberg-catalog/gradle.lockfile, metadata-service/openapi-analytics-servlet/gradle.lockfile, metadata-service/openapi-entity-servlet/generators/gradle.lockfile, metadata-service/openapi-entity-servlet/gradle.lockfile, metadata-service/openapi-servlet/gradle.lockfile, metadata-service/openapi-servlet/models/gradle.lockfile, metadata-service/opensearch-embedded/gradle.lockfile, metadata-service/plugin/gradle.lockfile, metadata-service/rate-limit/gradle.lockfile, metadata-service/restli-api/gradle.lockfile, metadata-service/restli-client-api/gradle.lockfile, metadata-service/restli-client/gradle.lockfile, metadata-service/restli-servlet-impl/gradle.lockfile, metadata-service/schema-registry-api/gradle.lockfile, metadata-service/schema-registry-servlet/gradle.lockfile, metadata-service/services/gradle.lockfile, metadata-service/servlet/gradle.lockfile, metadata-service/war/gradle.lockfile, metadata-utils/gradle.lockfile, mock-entity-registry/gradle.lockfile, test-models/gradle.lockfile, wiring-coverage/gradle.lockfile
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Gradle lock/configuration + uv lock + Python module resolver
기술제약: 다중 ingestion plugin/extra, 내부 project artifact, lock workspace/source·marker 검증
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

## M10 open-metadata/OpenMetadata

기존 선언 행 370 / 독립 양성 이름 279 / literal pin 행 108 / Lock 후보: ingestion/uv.lock, openmetadata-airflow-apis/uv.lock
전체 정확도산출불가: partial static declarations; excludes dependencyManagement, dynamic setup/Gradle evaluation, lock selection and resolved transitive edges; 완전 정답=false, 설치/전이/활성환경검증없음. 또한 실제 API실행차단으로A예측집합이없음.
추가필요: per-module/group/profile/environment resolved dependency closure; independent exact versions and activation selection; direct/transitive edges; source-complete declaration/lock validation
도구: Maven + ingestion/airflow uv lock inspector
기술제약: ingestion/Airflow 환경·extras를 분리; native wheels와 내부 artifact·parent/BOM
환경: 격리 Linux/Windows OS·architecture·Python/JDK 및 group/profile를 사전 선택. 아래 source_env는 원문 선언이며 실제 해석환경 미검증.
이번추가검증범위: None

정의: TP=prediction∩truth, FP=prediction−truth, FN=truth−prediction. Precision=TP/(TP+FP), Recall=TP/(TP+FN), F1=2PR/(P+R), 누락률=FN/(TP+FN). 분모정의불가및불완전전체정답은N/A. 부분known-positive coverage의나머지예측은FP로라벨링하지않는다. 미실행은 FN0/누락100으로바꾸지않는다.
