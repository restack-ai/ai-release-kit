# <img src="assets/readme/mark.svg" alt="키트 로고" align="left" width="36" height="36">AI Release Kit

[![Python 3.11 이상](assets/readme/python.svg)](#취약점-대시보드-체험하기)
[![라이선스 Apache-2.0](assets/readme/license.svg)](LICENSE)
[![CycloneDX 1.6](assets/readme/cyclonedx.svg)](docs/profile.md#read-the-output)
[![OpenVEX 0.2.0 일부 지원](assets/readme/openvex.svg)](docs/vex.md#how-matching-works)

애플리케이션, 모델 가중치, CycloneDX 소프트웨어 구성 명세서(SBOM)를 ZIP 하나로 묶습니다. Python CLI나 GitHub Actions로 의존성을 확인하고 배포 후에도 릴리스별 취약점을 추적할 수 있습니다.

[대시보드 체험](#취약점-대시보드-체험하기) · [예제 ZIP 만들기](#예제-zip-만들기) · [GitHub Actions](docs/github.md) · [v0.5.0](CHANGELOG.md#050) · [English](README.md)

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/dashboard-mobile.png">
  <img src="assets/readme/dashboard.png" width="100%" alt="가상 릴리스 5개의 탐지 결과 13건을 보여 주는 데모 대시보드. 이 중 7건이 릴리스 3개를 차단합니다.">
</picture>

## 취약점 대시보드 체험하기

저장소 최상위 디렉터리에서 **Python 3.11 이상**과 POSIX 셸로 실행하세요. Windows에서는 WSL을 사용하세요. 데모는 가상 데이터를 사용하므로 스캐너 없이 오프라인에서 실행할 수 있습니다.

```bash
python3 tools/example_monitor.py out/try
python3 -m releasekit --out out/try \
  dashboard out/try/evidence \
  --vex out/try/review.openvex.json
```

브라우저에서 `out/try/dashboard/dashboard.html`을 여세요. 릴리스 이름 **fernwick-chat-2.1**을 클릭하고 `DEMO-2026-001`을 펼쳐 보세요. 같은 취약점의 검토 상태가 릴리스마다 어떻게 다른지 비교할 수 있습니다.

<details>
<summary>검토 결과가 ‘Fixed’인데도 왜 차단되나요?</summary>

이 예제에서는 `1.4.2`의 수정 사항을 `1.4.0`에 적용하고 버전 번호를 그대로 두었습니다. 검토자는 이를 **Fixed**로 기록했고, 스캐너는 버전 정보에 따라 계속 **Critical**로 표시합니다. **Show all 3 findings for this advisory**를 누르면 세 릴리스의 탐지 결과만 모아 볼 수 있습니다.

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/finding-mobile.png">
  <img src="assets/readme/finding.png" width="100%" alt="DEMO-2026-001 상세 화면. 검토자는 fernwick-chat-2.1에 수정 사항을 적용했다고 기록했지만 스캐너는 demo-tokenizer 1.4.0을 계속 탐지합니다.">
</picture>

</details>

데모 대시보드에는 릴리스 5개에서 발견한 취약점 7종의 **탐지 결과 13건**이 표시됩니다. 이 중 5건은 아직 검토하지 않았습니다. 심각도가 `High`, `Critical` 또는 `Unknown`인 7건이 릴리스 3개를 차단합니다. **검토 기록을 남겨도 탐지 결과는 사라지지 않고 차단 상태도 유지됩니다.**

키트는 [OpenVEX 0.2.0 규격의 일부](docs/vex.md#how-matching-works)를 지원합니다. SBOM 해시, 버전을 포함한 패키지 URL, 취약점 ID가 모두 일치할 때만 해당 검토 기록을 적용합니다. 검토한 지 90일이 지나거나 심각도 또는 수정 권고 버전이 바뀌면 다시 검토하세요.

다시 실행할 때는 두 명령의 `out/try`를 모두 새 경로로 바꾸세요. 실제 릴리스는 [`monitor`로 재검사](docs/vex.md#create-the-reports)하거나 저장된 스캔 결과로 대시보드를 다시 만들 수 있습니다. 보고서는 비공개로 보관하세요. 대시보드와 상세 가이드는 영어로 제공됩니다.

## 예제 ZIP 만들기

Python 예측 프로그램과 로컬 라이브러리, 매개변수가 두 개인 모델을 ZIP으로 묶고 검증합니다. 이 예제도 오프라인으로 실행할 수 있습니다.

```bash
python3 -B examples/linear/payload/runtime/predict.py 3.5
python3 -m releasekit check
python3 -m releasekit demo
python3 -m releasekit verify --demo out/demo/bundle/*.zip
```

첫 명령은 `score=8.000`을 출력합니다. `-B` 옵션은 배포 파일에 Python 캐시가 섞이지 않게 합니다. `out/demo/bundle/`에서 다음 세 파일을 확인하세요.

| 파일 | 확인할 내용 |
| --- | --- |
| `*.zip` | 예측 프로그램, 라이브러리, 모델, SBOM, `SHA256SUMS` |
| `sbom.cdx.json` | ZIP에 포함된 것과 동일한 [CycloneDX 명세서](docs/profile.md#read-the-output) |
| `*.zip.sha256` | ZIP 파일 자체의 SHA-256 |

**데모 ZIP은 취약점 검사를 거치지 않았으므로 배포하지 마세요.** 릴리스 후보를 만들려면 작업 트리가 깨끗하고 Git 태그가 제품 버전과 정확히 일치해야 합니다. 후보 생성 시 Syft와 Grype로 실제 스캔을 수행합니다.

다시 빌드할 때는 `python3 -m releasekit --out out/second demo`처럼 새 디렉터리를 지정하세요.

### 저장소 세 개로 릴리스 연습하기

[오프라인 예제](examples/multi-repo/README.md)는 앱, 모델, 제품을 관리할 로컬 Git 저장소를 하나씩 만듭니다. Git 2.29 이상이 필요하며 토큰은 필요 없습니다. 예제에 설정된 원격 저장소로 푸시하지 마세요.

```bash
python3 tools/example_repos.py
python3 -m releasekit --sources out/example/product/sources.json \
  --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json \
  --repos out/example/repos --out out/example/result \
  verify --demo out/example/result/demo/bundle/*.zip
```

두 예제에서 만든 ZIP은 SHA-256이 같습니다. 각 구성요소의 커밋과 검토 기록을 가리키는 ID는 `out/example/result/demo/private/source-map.json`에만 남고 ZIP에는 포함되지 않습니다.

## 프로젝트에 도입하기

전체 명령은 `python3 -m releasekit --help`로 확인하세요. CLI는 Python 표준 라이브러리만 사용합니다. 실제 검사에서는 Syft로 패키지를 찾고 Grype로 알려진 취약점을 확인합니다. 이때 Grype가 취약점 데이터베이스를 내려받을 수 있습니다.

1. **배포할 파일을 정합니다.** 테스트에 쓰는 [`examples/linear`](examples/linear)는 그대로 두고 `project/`로 복사하세요. 복사본의 예제 파일을 실제 배포 파일로 바꾸고 셸에서 `export KIT_PROJECT=project`를 실행합니다. 버전을 따로 관리하는 모델은 별도 구성요소로 등록하세요. 비공개 가중치와 고객 데이터를 공개 저장소에 넣지 마세요.
2. **패키지 목록을 검토합니다.** [Syft와 Grype를 설치](docs/profile.md#prepare-the-reviewed-inventory)한 뒤 빌드한 소프트웨어 구성요소마다 `inventory`를 실행하세요. 검토한 목록을 `release.json`에 반영하고 `lock`으로 파일 해시를 갱신한 뒤 변경 사항을 확인합니다. [`policy.json`](examples/linear/policy.json)에서 허용할 라이선스(`allowed_licenses`)와 차단 기준(`block_at`)을 정하세요.
3. **빌드를 검사합니다.** 로컬과 풀 리퀘스트(PR)에서 `check`와 `scan`을 실행하세요. GitHub에서 [태그 보호 규칙과 검토자](docs/github.md#before-enabling-public-workflows)를 설정합니다.
4. **릴리스 후보를 만듭니다.** 검토한 커밋에 태그를 붙이고 [`candidate`와 `verify`](docs/github.md#local-release-rehearsal)를 실행하세요. 필요하면 [ZIP에 서명](#릴리스-후보에-서명하기)합니다. 담당자가 스캔 결과와 모델·데이터 사용 권한을 검토하고 [승인을 기록](templates/release-review.md)한 뒤 배포합니다.
5. **지원 중인 버전을 추적합니다.** [공개 SBOM을 등록](supported/README.md)하고 `monitor --require-enrolled`를 실행한 뒤 [실제로 검사한 릴리스 수](docs/github.md#check-the-monitored-count)를 확인하세요. 이 옵션을 쓰면 등록된 릴리스가 없을 때 명령이 실패합니다.

### GitHub Actions

기본 설정에서 이 저장소의 `v*` 태그는 예제만 스캔하고 아무것도 업로드하지 않습니다. 제품의 릴리스 후보를 만들려면 GitHub 저장소 변수 `KIT_PROJECT` 또는 `KIT_SOURCES`를 설정하세요. 그 뒤로는 모든 `v*` 태그가 제품 버전과 정확히 일치해야 합니다.

여러 저장소가 키트 하나를 공유한다면 [호출 워크플로에 검토한 키트의 커밋 SHA 40자리를 고정](docs/github.md#choose-a-caller)하세요. [호출 템플릿](templates/caller.yml)의 `handoff` 작업은 후보의 아티팩트 ID를 확인합니다. 배포는 자동으로 실행되지 않습니다. 배포 작업을 추가하기 전에 [후보 전달 조건](docs/github.md#hand-off-a-candidate)을 확인하세요.

GitHub에서 만든 후보에 나중에 오프라인으로 서명하려면 첫 태그를 푸시하기 전에 저장소 변수 `KIT_EVIDENCE_PUBLIC_KEY`에 검토팀의 OpenPGP 공개키를 등록하세요. 공개키가 없으면 작업 종료 시 내부 증적이 사라집니다. [`KIT_VEX`로 지정한 검토 파일](docs/github.md#supply-a-reviewed-vex-file)을 커밋하면 저장소에 읽기 권한이 있는 사람은 누구나 검토 내용을 볼 수 있습니다.

### 여러 저장소의 구성요소로 릴리스 만들기

`export-component`로 각 구성요소를 준비하고 `sources.json`에 사용할 커밋을 고정합니다. 키트는 [조직 내에서 비공개로 공유](docs/github.md#share-a-private-kit)할 수 있습니다. `fetch-sources`가 GitHub에서 가져오는 구성요소는 공개 저장소에 있어야 합니다. 자세한 절차는 [다중 저장소 가이드](docs/multi-repo.md)를 참고하세요.

### 모델 레지스트리의 가중치 고정하기

[`pin-model`](docs/registry.md)은 Hugging Face 리비전이나 MLflow 별칭이 가리키는 버전을 확인해 가중치 파일 하나를 내려받고, `release.json`에 넣을 SHA-256을 제안합니다. 학습 기록이나 배포자에게서 별도로 확인한 해시를 `--sha256`으로 전달하세요. 이 값을 생략하면 MLflow 모델은 처음 내려받은 파일을 그대로 신뢰합니다. 커밋하기 전에 모델 카드, 라이선스, `release.json` 변경 내용을 검토하세요. 검토한 파일은 `fetch-models`로 복원할 수 있습니다.

모델 레지스트리에 접속하는 명령은 `pin-model`과 `fetch-models`뿐입니다. 두 명령 모두 `--auth`를 지정할 때만 토큰을 보냅니다. `KIT_PINS`로 지정한 폴더는 비공개로 보관하세요. [GitHub Actions에서 사용하려고 이 폴더를 커밋](docs/github.md#supply-registry-pinned-models)하면 저장소를 읽을 수 있는 모든 사람이 폴더 내용도 볼 수 있습니다. **비공개 레지스트리에서 가져온 가중치도 ZIP을 받는 사람에게 전달됩니다.**

### 릴리스 후보에 서명하기

릴리스 후보에는 기본적으로 서명이 없습니다. [자체 키로 SLSA 출처 증명에 오프라인 서명](docs/provenance.md)하거나, 지원되는 요금제에서 [GitHub 증명](docs/github.md#sign-candidates-with-github-attestations)을 사용할 수 있습니다. 공개 저장소에서 GitHub 증명으로 서명하면 공개 로그에 영구 기록이 남습니다.

<details>
<summary>Cosign v3.1.7로 로컬 후보에 서명하고 검증하기</summary>

빌드, 서명, 검증에는 같은 버전의 키트를 사용하세요. 제품 버전과 일치하는 태그를 체크아웃하고 작업 트리가 깨끗한지 확인한 뒤 `KIT_PROJECT`를 설정합니다. 아래 경로와 저장소 이름은 실제 값으로 바꾸세요.

공개키는 ZIP과 별도로 신뢰할 수 있는 경로에서 받으세요. 개인키는 저장소, CI, 증적 디렉터리 밖에 보관합니다. 서명할 때만 [화면에 표시되지 않도록 암호를 입력](docs/provenance.md#3-create-a-test-key)한 뒤 `export COSIGN_PASSWORD`로 전달하세요.

```bash
ZIP=out/candidate/bundle/YOUR-RELEASE-NAME-v1.0.0-candidate.zip

python3 -m releasekit attest "$ZIP" \
  --repository YOUR-ORG/YOUR-PRODUCT --builder local \
  --key /secure/signing.key --public-key /trusted/signing.pub \
  --evidence out/candidate/private
unset COSIGN_PASSWORD

python3 -m releasekit verify-attestation "$ZIP" \
  --repository YOUR-ORG/YOUR-PRODUCT --builder local \
  --public-key /trusted/signing.pub
```

GitHub에서 빌드한 후보라면 `--builder local`을 `--builder OWNER/KIT@COMMIT`으로 바꾸고 검토한 커밋 SHA 40자리를 모두 적으세요. 서명에는 [복호화한 후보 증적](docs/github.md#evidence-and-approval)이 필요합니다. 검증은 신뢰할 수 있는 소스와 공개키, ZIP, 서명 파일만으로 가능합니다.

다중 저장소 릴리스는 고정한 커밋이 있는 로컬 복제본을 준비하고 명령 이름 앞에 `--sources`와 `--repos`를 지정하세요. 레지스트리에서 고정한 가중치는 `payload/` 또는 `KIT_PINS`로 지정한 폴더에 있어야 합니다.

키트가 없는 수신자도 [Cosign만으로 서명과 ZIP 해시를 확인](docs/provenance.md#verify-with-cosign-alone)할 수 있습니다. 이때 서명에 담긴 출처 정보는 수신자가 보유한 릴리스 기록과 직접 대조해야 합니다.

</details>

## 지원 범위

이 키트는 파일 형태로 배포하는 릴리스에 적합합니다. 모델 구성요소마다 `json`, `safetensors`, `onnx`, `gguf` 중 한 형식으로 된 가중치 파일 하나를 지원합니다. Docker 이미지는 하나당 아카이브 하나로 패키징합니다. 호스팅 서비스는 [배포 기록을 별도로 관리](docs/operations.md#hosted-ai-platforms)하세요.

키트는 파일 해시, 선언된 라이선스, 패키지 목록과 스캔 결과를 확인합니다. 최종 배포는 담당자가 승인하고 실행합니다. 키트가 모든 의존성과 취약점을 찾아낸다고 보장할 수는 없습니다. 모델 안전성 평가와 전체 학습 이력 입증은 지원 범위에 포함되지 않습니다. 특정 SLSA 등급을 충족한다고 주장하지 않습니다. [서명의 신뢰 범위](SECURITY.md#signing-trust)와 [팀별 역할](docs/operations.md)을 확인하세요.

**0.2.1 이전 버전에서 업그레이드하나요?** 여러 언어를 함께 쓴 릴리스는 [원본 배포 파일을 다시 스캔](CHANGELOG.md#021)하세요. 기존 SBOM만으로는 누락된 패키지를 찾을 수 없습니다.

## 기여하기

키트 최상위 디렉터리에서 `python3 -m unittest discover -s tests -v`를 실행하세요. 사전 준비와 선택 사항인 Cosign 테스트는 [로컬 검사 안내](CONTRIBUTING.md#local-checks)에 있습니다.

[검증 결과](docs/validation.md) · [보안 문제 신고](SECURITY.md) · [변경 이력](CHANGELOG.md) · [표준](docs/references.md) · [Apache License 2.0](LICENSE)
