# Syft/Grype 참조 무결성 정밀 검토

검토는원본JSON, CycloneDX, Grype출력의정적대조다. 도구를재실행하거나SBOM을고치지않았다. 공식스키마검증과그래프참조무결성은서로다른검사다.

|ID|회차|실제미정의ref|CDX에target존재|Syft원본artifact존재|raw관계수|스키마|참조무결성|Grype완료|
|---|---|---|---|---|---|---|---|---|
|M02|3|1b19b0a3a5c0dacc|False|False|28|통과|실패|완료|
|M02|2|1b19b0a3a5c0dacc|False|False|28|통과|실패|완료|
|M02|1|1b19b0a3a5c0dacc|False|False|28|통과|실패|완료|
|M01|3|6f49f030b018ef29|False|False|11|통과|실패|완료|
|M01|2|6f49f030b018ef29|False|False|11|통과|실패|완료|
|M01|1|6f49f030b018ef29|False|False|11|통과|실패|완료|
|J02|3|pkg:maven/org.apache.commons/commons-lang3@3.22.1-SNAPSHOT?package-id=3804818678982a94|False|False|7|통과|실패|완료|
|J02|2|pkg:maven/org.apache.commons/commons-lang3@3.22.1-SNAPSHOT?package-id=3804818678982a94|False|False|7|통과|실패|완료|
|J02|1|pkg:maven/org.apache.commons/commons-lang3@3.22.1-SNAPSHOT?package-id=3804818678982a94|False|False|7|통과|실패|완료|

J02/M01/M02각3회에서동일ref가반복된다. 원본artifactRelationships의dependency-of관계는해당ID를endpoint로갖지만artifact목록에그ID가없다. 이는관측사실이다. 원래프로젝트root/가상노드의표현의도, 대상정체성과변환구현의원인까지확인하지않았으므로Syft자체결함으로단정하지않는다.
패키지계수는실제Syft artifacts/정규화행에서계산하므로존재하지않는dependency node를더하지않았다. 이규칙에서참조문제자체로기존패키지집계수는바뀌지않는다. 그러나실제패키지정답과비교한미탐정도는알수없다. 간선/관계평가에는제한으로작용하므로정확도는N/A다.
Grype는63개파일전체가아니라각생성된SBOM을실제로받은별도CLI로그와결과를보존한다. 세입력의본실험9회모두완료했다. 빠진target identity의직접match는관찰되지않지만그정체성/영향버전독립 정답이없어취약점영향없음으로해석하지않는다. 반사실수정SBOM실행을하지않았으므로검출차이영향크기는N/A다.
추가필요근거: target프로젝트/가상노드정체성, 공식포맷/카탈로거root처리의도와버전별확인, 독립컴포넌트목록·간선정답, 해당패키지의실제취약점정답. 현재도구/조건의관측기술한계로보고한다.
data/syft-reference-review.json에각회차원본node와계수근거를제공한다. 미정의ref를제거하거나보정한결과로바꾸지않았다.

## 추가 관찰: Gradle lock 주석 패키지 후보

M04의java-gradle-lockfile-cataloger가 # To regenerate this file, run: ./gradlew dependencies --write-locks 주석을이름/버전처럼관찰한레코드가있다. 원문줄·PURL·카탈로거를 data/syft-additional-observations.json에연결했다. 이번집계에서삭제하지않고후보오탐으로검토대기한다. 이사례만으로전체Precision을계산하지않는다.
