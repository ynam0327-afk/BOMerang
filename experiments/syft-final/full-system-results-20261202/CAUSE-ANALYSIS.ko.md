# 저장소별 원인과 개선 검토

성공8/부분5/실패7의기존판정을유지한다. 복수라벨은관측된증거이며모든라벨이구현결함을뜻하지않는다. 실패 입력의파서관찰값은N/A다.

## P01 pallets/flask — 성공

현재분류기준에서확인된원인없음. 정확도나완전성을검증한의미는아니다.

입력 파일/ZIP/해제크기와예측한도: {"id": "P01", "files": 45, "uncompressed_bytes": 692224, "zip_bytes": 208659, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## P02 encode/httpx — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/P02/rep-01/bomerang",
    "graph_records": 14,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/P02/rep-02/bomerang",
    "graph_records": 14,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/P02/rep-03/bomerang",
    "graph_records": 14,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "P02", "files": 46, "uncompressed_bytes": 364113, "zip_bytes": 100062, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## P03 psf/requests — 부분 성공


**Python 입력 발견**
[
  {
    "evidence": "inputs/scoped/P03/setup.py:61-66,98; graph/declaration empty in all repeats",
    "interpretation": "setup.py install_requires literal list exists but integrated discovery output absent; no external execution performed"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "P03", "files": 61, "uncompressed_bytes": 4551641, "zip_bytes": 3668635, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## P04 python-poetry/poetry — 성공

현재분류기준에서확인된원인없음. 정확도나완전성을검증한의미는아니다.

입력 파일/ZIP/해제크기와예측한도: {"id": "P04", "files": 222, "uncompressed_bytes": 3050401, "zip_bytes": 1961277, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## P05 pypa/pipenv — 부분 성공


**Lock 충돌/선택**
[
  {
    "evidence": "all repeats consistency.declaration_errors multiple_lock_files",
    "interpretation": "explicit selection required; not automatically a parser defect; lock observations retained"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "P05", "files": 628, "uncompressed_bytes": 10790188, "zip_bytes": 4486361, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## J01 spring-projects/spring-petclinic — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/J01/rep-01/bomerang",
    "graph_records": 41,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J01/rep-02/bomerang",
    "graph_records": 41,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J01/rep-03/bomerang",
    "graph_records": 41,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "J01", "files": 113, "uncompressed_bytes": 1298734, "zip_bytes": 478694, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## J02 apache/commons-lang — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/J02/rep-01/bomerang",
    "graph_records": 5,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J02/rep-02/bomerang",
    "graph_records": 5,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J02/rep-03/bomerang",
    "graph_records": 5,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "J02", "files": 349, "uncompressed_bytes": 5919607, "zip_bytes": 1355382, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## J03 google/guava — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/J03/rep-01/bomerang",
    "graph_records": 19,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J03/rep-02/bomerang",
    "graph_records": 19,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/J03/rep-03/bomerang",
    "graph_records": 19,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "J03", "files": 2052, "uncompressed_bytes": 17968107, "zip_bytes": 5328052, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## J04 square/retrofit — 부분 성공


**Java/Gradle 탐지 범위**
[
  {
    "evidence": "inputs/scoped/J04/retrofit/build.gradle:35-47; libs.* aliases and gradle/libs.versions.toml exist; all A graphs empty",
    "interpretation": "observed Gradle version-catalog coverage gap; exact binary internal root cause not established"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "J04", "files": 965, "uncompressed_bytes": 5845325, "zip_bytes": 1680063, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## J05 spring-projects/spring-security — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/J05/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/J05/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/J05/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "J05", "files": 3029, "uncompressed_bytes": 21283697, "zip_bytes": 6820684, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": false}

## M01 apache/flink — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M01/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M01/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M01/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M01", "files": 11775, "uncompressed_bytes": 79025577, "zip_bytes": 24220614, "nginx_20_mib_prediction": false, "backend_30_mib_3000_files_150_mib_prediction": false}

## M02 apache/beam — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M02/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M02/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M02/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M02", "files": 10423, "uncompressed_bytes": 79622431, "zip_bytes": 25758405, "nginx_20_mib_prediction": false, "backend_30_mib_3000_files_150_mib_prediction": false}

## M03 GoogleCloudPlatform/microservices-demo — 부분 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/M03/rep-02/bomerang",
    "graph_records": 18,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M03/rep-03/bomerang",
    "graph_records": 18,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

**OSV 조회 실패**
[
  {
    "case": "runs/full-system-01/M03/rep-02/bomerang",
    "failed_packages": 121
  }
]

**NVD timeout**
[
  {
    "case": "runs/full-system-01/M03/rep-01/bomerang",
    "metadata": "runs/full-system-01/M03/rep-01/bomerang/http-responses/4624-384.json",
    "host": "services.nvd.nist.gov",
    "http_status": null,
    "error_type": "TimeoutError",
    "seconds": 15.872088999998596,
    "request_utc": 1796198582.77348
  },
  {
    "case": "runs/full-system-01/M03/rep-03/bomerang",
    "metadata": "runs/full-system-01/M03/rep-03/bomerang/http-responses/41860-367.json",
    "host": "services.nvd.nist.gov",
    "http_status": null,
    "error_type": "TimeoutError",
    "seconds": 15.515894500000286,
    "request_utc": 1796199126.1641552
  }
]

**백엔드 600초 시간 예산**
[
  {
    "case": "runs/full-system-01/M03/rep-01/bomerang",
    "evidence": "HTTP502 and source subprocess timeout at 600 seconds",
    "type": "backend time budget / external lookup interaction, not import/module failure"
  }
]

**모듈 간 버전/환경 충돌**
[
  {
    "evidence": "dependency_conflicts in observed graph records",
    "interpretation": "multiple pins/incompatible direct pins across retained modules; module environment policy unresolved"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M03", "files": 341, "uncompressed_bytes": 6051470, "zip_bytes": 4610774, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## M04 open-telemetry/opentelemetry-demo — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/M04/rep-01/bomerang",
    "graph_records": 25,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M04/rep-02/bomerang",
    "graph_records": 25,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M04/rep-03/bomerang",
    "graph_records": 25,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/M04-clean-replacement-01/attempt-01/bomerang",
    "graph_records": 25,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

**모듈 간 버전/환경 충돌**
[
  {
    "evidence": "dependency_conflicts in observed graph records",
    "interpretation": "multiple pins/incompatible direct pins across retained modules; module environment policy unresolved"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M04", "files": 634, "uncompressed_bytes": 7060648, "zip_bytes": 3235387, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## M05 apache/sedona — 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/M05/rep-01/bomerang",
    "graph_records": 74,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M05/rep-02/bomerang",
    "graph_records": 74,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M05/rep-03/bomerang",
    "graph_records": 74,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

**모듈 간 버전/환경 충돌**
[
  {
    "evidence": "dependency_conflicts in observed graph records",
    "interpretation": "multiple pins/incompatible direct pins across retained modules; module environment policy unresolved"
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M05", "files": 1146, "uncompressed_bytes": 8712858, "zip_bytes": 3181238, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## M06 apache/flink-statefun — 부분 성공


**버전 미확정**
[
  {
    "case": "runs/full-system-01/M06/rep-01/bomerang",
    "graph_records": 44,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M06/rep-02/bomerang",
    "graph_records": 44,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  },
  {
    "case": "runs/full-system-01/M06/rep-03/bomerang",
    "graph_records": 44,
    "policy": "resolve_maven=false; source uncertainty retained, not automatically parser failure"
  }
]

**NVD timeout**
[
  {
    "case": "runs/full-system-01/M06/rep-02/bomerang",
    "metadata": "runs/full-system-01/M06/rep-02/bomerang/http-responses/29804-27.json",
    "host": "services.nvd.nist.gov",
    "http_status": null,
    "error_type": "TimeoutError",
    "seconds": 15.533474200001365,
    "request_utc": 1796210720.607392
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M06", "files": 580, "uncompressed_bytes": 2166886, "zip_bytes": 845199, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": true}

## M07 apache/spark — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M07/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M07/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  },
  {
    "case": "runs/full-system-01/M07/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "압축 해제 크기 제한 초과"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M07", "files": 5587, "uncompressed_bytes": 66752231, "zip_bytes": 18997642, "nginx_20_mib_prediction": true, "backend_30_mib_3000_files_150_mib_prediction": false}

## M08 feast-dev/feast — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M08/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M08/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M08/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M08", "files": 1722, "uncompressed_bytes": 94719551, "zip_bytes": 74396065, "nginx_20_mib_prediction": false, "backend_30_mib_3000_files_150_mib_prediction": false}

## M09 datahub-project/datahub — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M09/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M09/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M09/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M09", "files": 13898, "uncompressed_bytes": 112654238, "zip_bytes": 44272125, "nginx_20_mib_prediction": false, "backend_30_mib_3000_files_150_mib_prediction": false}

## M10 open-metadata/OpenMetadata — 실패


**API 입력 제한**
[
  {
    "case": "runs/full-system-01/M10/rep-01/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M10/rep-02/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  },
  {
    "case": "runs/full-system-01/M10/rep-03/bomerang",
    "HTTP": 413,
    "response": {
      "detail": "30MB 이하 ZIP만 지원"
    }
  }
]

입력 파일/ZIP/해제크기와예측한도: {"id": "M10", "files": 22119, "uncompressed_bytes": 468382275, "zip_bytes": 286160590, "nginx_20_mib_prediction": false, "backend_30_mib_3000_files_150_mib_prediction": false}

## 수정 검토와 운영 제한의 구분

구현/기능범위검토: P03 setup.py 정적직접의존성발견누락, J04 libs.* alias Gradle선언범위, HTTP200빈결과의명시적커버리지진단. 이분석에서수정하지않았다.
의도된정책/입력설정: P05복수Lock명시선택, resolve_maven=false에따른미확정 버전, 서로다른모듈/환경pin을합산한충돌. 자동해소를결함수정으로가정하지않는다.
운영상한: ZIP/API파일수·용량, 백엔드600초, NVD익명throttle/timeout 및OSV연결오류. 실패를 의존성 누락률로 환산하지 않는다.
미확정원인: Syft raw관계target과CycloneDX ref 불일치의root표현/변환구현원인 및실제취약점영향. 독립근거추가전도구결함/취약점미탐으로단정하지않는다.
