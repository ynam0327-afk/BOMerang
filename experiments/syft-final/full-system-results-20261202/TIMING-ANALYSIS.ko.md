# 처리 시간 상세

단위초. 기본A=API POST, B=입력준비+Syft CLI+Grype CLI. 정상source completed 표본만사용하되분석부분 성공(빈그래프등)과동일의미가아니다. 모/표본표준편차를모두제공한다.

|ID|도구|주실험n|추가n|정상n|서비스부분n|실패n|절전제외n|중앙값|최소|최대|모표준편차|표본표준편차|
|---|---|---|---|---|---|---|---|---|---|---|---|---|
|P01|bomerang|3|0|3|0|0|0|29.446|29.345|30.707|0.620|0.759|
|P01|syft-grype|3|0|3|0|0|0|3.542|3.518|3.607|0.038|0.046|
|P02|bomerang|3|0|3|0|0|0|188.368|184.103|228.299|19.905|24.379|
|P02|syft-grype|3|0|3|0|0|0|3.303|3.302|3.309|0.003|0.004|
|P03|bomerang|3|0|3|0|0|0|0.540|0.524|0.542|0.008|0.010|
|P03|syft-grype|3|0|3|0|0|0|3.539|3.505|3.615|0.046|0.056|
|P04|bomerang|3|0|3|0|0|0|42.440|37.816|49.574|4.837|5.924|
|P04|syft-grype|3|0|3|0|0|0|4.467|4.367|5.595|0.557|0.682|
|P05|bomerang|3|0|3|0|0|0|2.612|2.463|2.817|0.145|0.178|
|P05|syft-grype|3|0|3|0|0|0|6.299|6.099|6.371|0.115|0.141|
|J01|bomerang|3|0|3|0|0|0|3.496|3.397|3.597|0.082|0.100|
|J01|syft-grype|3|0|3|0|0|0|6.835|5.874|6.875|0.463|0.567|
|J02|bomerang|3|0|3|0|0|0|4.823|3.858|5.316|0.606|0.742|
|J02|syft-grype|3|0|3|0|0|0|6.725|6.428|7.763|0.572|0.701|
|J03|bomerang|3|0|3|0|0|0|10.463|9.634|11.117|0.607|0.743|
|J03|syft-grype|3|0|3|0|0|0|17.328|17.238|19.109|0.862|1.055|
|J04|bomerang|3|0|3|0|0|0|30.523|29.293|34.700|2.314|2.834|
|J04|syft-grype|3|0|3|0|0|0|31.639|26.488|48.058|9.198|11.265|
|J05|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|J05|syft-grype|3|0|3|0|0|0|20.146|19.178|21.056|0.767|0.939|
|M01|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M01|syft-grype|3|0|3|0|0|0|58.557|55.511|67.348|5.019|6.146|
|M02|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M02|syft-grype|3|0|3|0|0|0|71.829|66.278|82.809|6.869|8.413|
|M03|bomerang|3|0|0|2|1|0|N/A|N/A|N/A|N/A|N/A|
|M03|syft-grype|3|0|3|0|0|0|5.112|4.604|5.556|0.389|0.476|
|M04|bomerang|3|1|3|0|0|1|200.864|198.560|210.155|5.012|6.138|
|M04|syft-grype|3|0|3|0|0|0|8.040|7.150|8.930|0.727|0.890|
|M05|bomerang|3|0|3|0|0|0|99.190|95.730|123.324|12.274|15.032|
|M05|syft-grype|3|0|3|0|0|0|6.709|5.157|6.749|0.741|0.908|
|M06|bomerang|3|0|2|1|0|0|101.503|94.910|108.096|6.593|9.324|
|M06|syft-grype|3|0|3|0|0|0|4.248|4.002|5.183|0.509|0.623|
|M07|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M07|syft-grype|3|0|3|0|0|0|10.828|10.597|10.931|0.140|0.171|
|M08|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M08|syft-grype|3|0|3|0|0|0|10.476|10.409|10.552|0.058|0.071|
|M09|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M09|syft-grype|3|0|3|0|0|0|77.584|64.212|81.349|7.353|9.006|
|M10|bomerang|3|0|0|0|3|0|N/A|N/A|N/A|N/A|N/A|
|M10|syft-grype|3|0|3|0|0|0|32.225|32.204|32.656|0.208|0.255|

## 가장 가까운 단계 후보 — 엄격한 동일 경계 비교 N/A

A dependency+SBOM은Python외부메타데이터해석이포함될수있고, B Syft는다른생태계/카탈로거/범위다. A보안분석은SBOM생성보다앞서므로단계순서도다르다. 아래값으로같은작업의속도비를계산하지않는다.

|ID|A dep+SBOM 중앙값|B Syft 중앙값|A OSV/NVD 조회 중앙값|A 조회/API 비율 중앙값|
|---|---|---|---|---|
|P01|0.226|0.870|28.741|0.979|
|P02|78.896|0.836|115.331|0.569|
|P03|0.091|0.895|0.000|0.001|
|P04|0.244|1.064|41.316|0.974|
|P05|0.292|1.216|0.000|0.000|
|J01|0.441|1.945|2.114|0.605|
|J02|0.501|1.890|2.163|0.467|
|J03|3.303|2.405|0.001|0.000|
|J04|4.548|2.118|0.001|0.000|
|J05|N/A|2.183|N/A|N/A|
|M01|N/A|5.606|N/A|N/A|
|M02|N/A|7.486|N/A|N/A|
|M03|N/A|1.250|N/A|N/A|
|M04|53.700|1.805|143.262|0.713|
|M05|23.394|1.599|67.617|0.703|
|M06|5.369|1.146|93.365|0.920|
|M07|N/A|2.896|N/A|N/A|
|M08|N/A|2.840|N/A|N/A|
|M09|N/A|17.611|N/A|N/A|
|M10|N/A|7.802|N/A|N/A|

## 실패·부분 및 절전 원본 — 정상 통계와 분리

|ID|회차|원본상태|API초|worker초|정상제외사유|
|---|---|---|---|---|---|
|J05|1|upload_limit_exceeded|8.178|8.251|upload_limit_exceeded|
|J05|2|upload_limit_exceeded|4.186|4.249|upload_limit_exceeded|
|J05|3|upload_limit_exceeded|5.822|5.881|upload_limit_exceeded|
|M01|1|upload_limit_exceeded|5.884|5.950|upload_limit_exceeded|
|M01|2|upload_limit_exceeded|6.272|6.346|upload_limit_exceeded|
|M01|3|upload_limit_exceeded|5.436|5.503|upload_limit_exceeded|
|M02|1|upload_limit_exceeded|4.950|5.024|upload_limit_exceeded|
|M02|2|upload_limit_exceeded|7.510|7.575|upload_limit_exceeded|
|M02|3|upload_limit_exceeded|5.596|5.676|upload_limit_exceeded|
|M03|1|failed|601.603|601.661|failed|
|M03|2|partial_service_failure|78.677|81.795|partial_service_failure|
|M03|3|partial_service_failure|565.397|567.917|partial_service_failure|
|M04|2|completed|10278.678|10285.035|connected standby overlap; original retained|
|M06|2|partial_service_failure|105.837|106.651|partial_service_failure|
|M07|1|upload_limit_exceeded|3.225|3.285|upload_limit_exceeded|
|M07|2|upload_limit_exceeded|3.243|3.292|upload_limit_exceeded|
|M07|3|upload_limit_exceeded|3.262|3.312|upload_limit_exceeded|
|M08|1|upload_limit_exceeded|0.269|0.324|upload_limit_exceeded|
|M08|2|upload_limit_exceeded|0.216|0.266|upload_limit_exceeded|
|M08|3|upload_limit_exceeded|0.223|0.274|upload_limit_exceeded|
|M09|1|upload_limit_exceeded|0.134|0.194|upload_limit_exceeded|
|M09|2|upload_limit_exceeded|0.131|0.204|upload_limit_exceeded|
|M09|3|upload_limit_exceeded|0.142|0.208|upload_limit_exceeded|
|M10|1|upload_limit_exceeded|0.990|1.065|upload_limit_exceeded|
|M10|2|upload_limit_exceeded|0.831|0.884|upload_limit_exceeded|
|M10|3|upload_limit_exceeded|0.871|0.924|upload_limit_exceeded|

M04정상3개는원래1·3회차및추가1회다. 짧은413/빈그래프/lock충돌시간을분석성능우위로해석하지않는다. 단계별분포·worker전체경계·처리조건은data/timing-statistics.json. stage security_pipeline은inclusive이므로query/normalize/matching/risk와합산하지않는다. DB업데이트/입력원본준비/브라우저렌더링시간은분리됐으며미측정단계는N/A다.

## 외부 조회 시간의 분해 — 관측된 HTTP 호출 합

아래는 정상 표본에서 호스트별로 관측한 HTTP 호출 wall time 합의 중앙값이다. OSV/NVD 엔진 전체 시간이 아니다. NVD의 익명 클라이언트 간격 대기, 스케줄링, 실패 후 처리와 미완료 요청은 HTTP 합에서 빠질 수 있다. query inclusive 단계와 중복 합산하거나 차이를 모두 NVD 대기로 단정하지 않는다. API가 차단된 입력은 N/A다.

|ID|정상n|OSV HTTP합 중앙값초|NVD HTTP합 중앙값초|PyPI HTTP합 중앙값초|
|---|---|---|---|---|
|P01|3|8.899|6.945|0|
|P02|3|71.890|15.700|77.712|
|P03|3|0|0|0|
|P04|3|41.205|0|0|
|P05|3|0|0|0|
|J01|3|2.107|0|0|
|J02|3|2.154|0|0|
|J03|3|0|0|0|
|J04|3|0|0|0|
|J05|0|N/A|N/A|N/A|
|M01|0|N/A|N/A|N/A|
|M02|0|N/A|N/A|N/A|
|M03|0|N/A|N/A|N/A|
|M04|3|142.172|0|46.144|
|M05|3|64.026|1.565|16.735|
|M06|2|12.518|12.462|0.000|
|M07|0|N/A|N/A|N/A|
|M08|0|N/A|N/A|N/A|
|M09|0|N/A|N/A|N/A|
|M10|0|N/A|N/A|N/A|

data/http-time-breakdown.json에 정상·부분·실패·M04 절전 원본을 모두 보존했다. 요청의 실제 경과시간은 원본 metadata의 seconds이며 새로운 측정이 아니다. NVD timeout과 부분 완료를 성공0개로 치환하지 않는다.
