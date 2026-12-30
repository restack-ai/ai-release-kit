# AI Release Kit v0.5.0 한국어 안내

[English](README.md) · [팀별 역할](docs/operations.md) · [입력 형식](docs/profile.md) · [모델 레지스트리](docs/registry.md) · [취약점 검토](docs/vex.md) · [GitHub 설정](docs/github.md)

AI 서비스를 만드는 팀이나 오픈소스 유지관리자가 배포 파일, 소프트웨어 의존성, 모델 가중치를 한 릴리스 단위로 확인할 수 있는 시작 프로젝트입니다. 제품마다 저장소를 몇 개 쓰든 실제로 함께 전달하는 구성요소를 기준으로 CycloneDX 1.6 SBOM을 만듭니다.

예제 제품 `scalar-predictor v1.0.0`은 추론 앱 `1.2.0`, 앱에 포함된 라이브러리 `0.4.0`, 모델 `0.2.0`을 함께 배포합니다. 모델 버전만 바뀌어도 제품의 새 릴리스에서 어떤 가중치를 사용했는지 확인할 수 있습니다.

v0.5.0에서는 지원 중인 릴리스의 취약점과 검토 결과를 대시보드에서 함께 볼 수 있습니다. 스캐너 없이 [가상 데이터로 먼저 체험](#취약점-대시보드-체험하기)해 보세요. `monitor`는 이제 스캔 결과 옆에 비공개 `dashboard.html`과 `report.json`을 만듭니다. 새 명령 `dashboard`는 저장된 스캔 결과로 두 파일을 다시 만들며 스캔은 하지 않습니다. 두 명령 모두 `--vex FILE`로 [검토를 마친 OpenVEX 파일](docs/vex.md)을 받습니다. 등록된 SBOM의 해시, 취약점 ID, 버전이 포함된 패키지 URL이 모두 일치할 때만 검토 기록을 적용합니다. 검토 기록이 있어도 취약점은 목록에 그대로 남고 차단도 풀리지 않습니다.

v0.4.0부터는 [Hugging Face나 MLflow의 모델 가중치를 고정](#모델-레지스트리의-가중치-고정하기)할 수 있습니다. `pin-model`은 가중치 파일 하나를 내려받아 검토할 SHA-256을 제안하고, `fetch-models`는 나중에 같은 파일을 복원합니다. 레지스트리의 모델 이름, 버전, 경로는 비공개 폴더에 남습니다. 공개 SBOM에는 가중치의 SHA-256과 비공개 기록의 해시가 들어갑니다. 레지스트리 연동은 선택 사항입니다. 두 명령을 제외한 나머지 명령은 모델 레지스트리에 접속하지 않습니다.

v0.3.0부터는 릴리스 후보에 서명할 수 있습니다. 직접 보관하는 키로 오프라인에서 서명하거나, 지원되는 GitHub 요금제에서 GitHub 증명을 사용합니다. 서명은 선택 사항이며 기본 후보에는 서명이 없습니다. [서명 방식 비교](#4-릴리스-후보에-서명하기)를 먼저 확인하세요.

v0.2.2부터는 같은 조직의 비공개 저장소에서 키트를 호출할 수 있습니다. 제품 태그로 생성한 후보는 배포 작업에 넘기기 전에 아티팩트 ID를 확인합니다. 주간 검사 로그에는 지원 중인 SBOM을 몇 건 검사했는지 표시합니다.

**v0.2.1 이전에 여러 언어를 함께 배포했다면 원본 파일을 다시 검사하세요.** Syft 환경 설정에 따라 일부 패키지가 목록에서 빠질 수 있었습니다. 현재 버전의 `scan`으로 원본 배포 파일을 검사하고 검토한 목록과 대조하세요. 기존 SBOM만 재검사하면 누락된 항목을 발견할 수 없습니다.

## 1. 오프라인으로 실행하기

Python 3.11 이상을 사용합니다. Windows에서는 WSL을 권장합니다. 압축을 풀고 프로젝트 최상위 디렉터리에서 실행하세요.

```bash
python3 -B examples/linear/payload/runtime/predict.py 3.5
python3 -m releasekit check
python3 -m releasekit demo
python3 -m releasekit verify --demo out/demo/bundle/*.zip
python3 -m unittest discover -s tests -v
```

첫 명령의 결과는 `score=8.000`입니다. `out/demo/bundle/`에 예제 ZIP, ZIP의 SHA-256, 별도 SBOM이 생성됩니다. ZIP 안에도 SBOM과 각 파일의 체크섬이 들어갑니다. 같은 경로에 기존 결과가 있으면 덮어쓰지 않습니다. 다시 실행하려면 `python3 -m releasekit --out out/second demo`처럼 새 경로를 사용하세요.

**데모에서는 취약점 스캔을 수행하지 않습니다.** 실제 릴리스 후보를 만들려면 Syft와 Grype로 스캔하고 Git 태그와 버전을 일치시켜야 합니다. `verify`는 ZIP을 신뢰할 수 있는 로컬 파일 및 명세와 비교합니다. 서명은 확인하지 않습니다.

### 취약점 대시보드 체험하기

스캐너를 설치하거나 릴리스를 등록하기 전에 스캔 결과와 검토 기록이 어떻게 표시되는지 볼 수 있습니다. 두 명령 모두 Python 표준 라이브러리만으로 오프라인에서 실행됩니다. 제품, 취약점, 검토 기록은 모두 가상 데이터입니다.

```bash
python3 tools/example_monitor.py out/try
python3 -m releasekit --out out/try dashboard out/try/evidence --vex out/try/review.openvex.json
```

브라우저에서 `out/try/dashboard/dashboard.html`을 여세요. 릴리스 5개에서 발견된 취약점 13건이 표시되며, 그중 5건은 아직 검토하지 않은 상태입니다. 막대를 선택해 목록을 좁히고 항목을 펼쳐 다른 릴리스의 같은 취약점과 비교하세요. 같은 폴더의 `draft.openvex.json`에는 기존 검토 기록과 새로 검토할 항목이 함께 들어 있습니다.

데모의 차단 기준은 `High`이고 릴리스 3개가 이 기준에 걸립니다. `fernwick-chat-2.1`은 차단 대상 취약점을 `fixed`와 `not_affected`로 검토했지만 차단 상태가 유지됩니다. 실제 릴리스를 검사할 때 `monitor`는 `policy.json`의 `block_at` 값을 기준으로 사용합니다. 심각도를 알 수 없는 경우에도 차단합니다.

각 검토 기록은 검토 시점부터 90일이 지나거나 심각도 또는 수정 권고 버전이 바뀌면 재검토해야 합니다. GitHub에서 검토 파일을 사용하려면 호출 저장소의 `KIT_VEX` 변수에 이 파일의 상대 경로를 지정하세요. 저장소를 읽을 수 있는 사람은 검토 내용도 볼 수 있습니다. 공개하기 어려운 기록은 [암호화해 보관한 증적](docs/github.md#replay-monitoring-evidence)을 복호화한 뒤 로컬에서만 적용하세요.

데모를 다시 실행하려면 두 명령의 `out/try`를 모두 새 경로로 바꾸세요. [실제 보고서 생성](docs/vex.md#create-the-reports), [초안 검토](docs/vex.md#review-a-draft), [파일 보호](docs/vex.md#protect-the-files) 방법은 취약점 검토 가이드에 있습니다.

## 2. 앱과 모델이 서로 다른 저장소에 있는 경우

Python 3.11 이상과 Git 2.29 이상으로 실행합니다. 예제는 로컬 Git 저장소 세 개를 만들고, 제품 저장소에만 `v1.0.0` 태그를 붙입니다. 기존 Git 설정을 바꾸거나 GitHub로 코드를 보내지 않습니다.

```bash
python3 tools/example_repos.py
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result verify --demo out/example/result/demo/bundle/*.zip
```

| 저장소 | 관리 항목 |
| --- | --- |
| runtime | 추론 코드 1.2.0, 내장 라이브러리 0.4.0, 모델 의존 관계 |
| model | 가중치 0.2.0, 모델 카드, 라이선스 |
| product | 구성요소별 커밋과 검토 참조를 담은 `sources.json`, 공통 정책 `policy.json`, 제품 태그 |

`out/example/result/demo/bundle/`의 ZIP과 `sbom.cdx.json`은 사용자에게 전달할 내용의 예시입니다. `out/example/result/demo/private/source-map.json`에는 각 구성요소의 출처, 커밋, 검토 참조와 해시가 남습니다. ZIP에 이 파일은 포함되지 않습니다. 공개 제품 저장소에 올리는 `sources.json` 자체는 누구나 볼 수 있으므로 검토 사유나 비공개 URL을 넣지 마세요.

모델만 변경되면 새 모델 버전과 커밋을 선택하고 제품 버전을 올립니다. 변경하지 않은 앱의 기존 버전은 유지할 수 있습니다. 후보 생성 시 앱도 최신 취약점 정보로 다시 검사합니다. 예제의 저장소 주소는 로컬 실습용이므로 GitHub에서 가져오거나 푸시하지 마세요.

여러 저장소의 구성요소를 조합할 때는 검사 전에 `private/source-map.json`에 출처와 커밋을 기록합니다. 검사가 중단되어도 이 파일로 입력을 추적할 수 있습니다. 검사 중 출처 기록이 바뀌면 릴리스 후보를 만들지 않습니다.

## 3. 팀에 맞게 바꾸기

```bash
cp -R examples/linear project
export KIT_PROJECT=project
mkdir -p out
bash tools/install-scanners.sh "$PWD/out/scanners"
export PATH="$PWD/out/scanners:$PATH"
python3 tools/check_scanner_coverage.py
python3 -m releasekit inventory project/payload/runtime
python3 -m releasekit scan
```

위 설치 스크립트는 Linux x86_64용입니다. 설치와 취약점 데이터베이스 갱신에는 네트워크가 필요합니다. 다른 플랫폼에서는 검증된 Syft와 Grype 실행 파일을 PATH에 등록할 수 있습니다.

1. 테스트에서 쓰는 원본 예제는 유지하고 `project/payload/`에 배포 대상 파일만 넣습니다. 공개할 수 없는 가중치와 고객 데이터는 공개 저장소에 넣지 마세요.
2. `inventory` 결과인 `out/inventory/packages.json`을 실제 빌드와 대조하고 검토한 항목을 `project/release.json`에 반영합니다. 파일을 바꾼 뒤 `python3 -m releasekit lock`으로 해시를 갱신하고 변경 내역을 검토합니다.
3. `policy.json`에서 라이선스 목록과 차단 기준을 정합니다. 예제는 High 이상과 심각도 미상 항목을 차단합니다. 예외에는 해당 구성요소, 버전, 파일 집합의 해시, 패키지, 취약점, 검토자와 만료일이 필요합니다.
4. GitHub 저장소 변수 `KIT_PROJECT`를 `project`로 설정합니다. PR에서 검사하고, 검토를 마친 커밋에 제품 버전과 같은 `v*` 태그를 붙이면 후보를 만듭니다. 이 워크플로는 GitHub Release를 자동으로 발행하거나 배포하지 않습니다.
5. 배포 후 지원 중인 공개 SBOM을 `supported/`에 등록합니다. 매주 재검사하며 미등록 릴리스는 대상에서 빠집니다. [실제 검사한 릴리스 수](docs/github.md#check-the-monitored-count)도 확인하세요. 내부 검토 자료는 접근을 제한한 별도 저장소에 보관하세요.

키트 저장소에 `KIT_PROJECT`와 `KIT_SOURCES`가 모두 없으면 `v*` 태그는 키트 버전을 나타냅니다. 이때는 검사와 예제 스캔만 실행합니다. 둘 중 하나를 설정하면 태그와 제품 버전이 정확히 일치하는지 확인한 뒤 후보를 만듭니다.

### 모델 레지스트리의 가중치 고정하기

가중치가 Hugging Face나 MLflow에 있다면 `pin-model`로 파일 하나를 내려받고 SHA-256을 `release.json`에 반영할 수 있습니다. MLflow 별칭은 버전 번호로, Hugging Face 브랜치나 태그는 전체 커밋 SHA로 바꿔 기록합니다. 나중에 별칭이나 브랜치가 바뀌어도 검토한 파일로 빌드합니다.

검토한 모델 구성요소가 있는 `project/` 사본에서 시작하세요. `payload/model/`에 다른 가중치가 있으면 먼저 프로젝트 밖으로 옮깁니다. 저장 폴더는 체크아웃 밖에 둡니다. 아래 두 폴더를 지정한 다음 사용할 레지스트리의 명령 **하나만** 실행하세요. 대문자로 표시한 예시 값과 서버 주소는 실제 값으로 바꿉니다.

```bash
unset KIT_SOURCES KIT_REPOS
export KIT_PROJECT=project
export KIT_PINS=../model-store
```

**MLflow**

```bash
export MLFLOW_TRACKING_URI=https://mlflow.example.com
python3 -m releasekit pin-model model models:/NAME/VERSION \
  --file PATH/IN/MODEL/model.safetensors --sha256 EXPECTED_SHA256
```

**Hugging Face**

```bash
python3 -m releasekit pin-model model hf://OWNER/MODEL@REVISION \
  --file model.safetensors --sha256 EXPECTED_SHA256
```

`EXPECTED_SHA256`에는 레지스트리와 별도로 학습 작업 기록이나 배포자에게서 확인한 값을 넣으세요. MLflow에서 `--sha256`을 생략하면 처음 내려받은 파일을 그대로 신뢰하며 경고를 표시합니다. 커밋하기 전에 `release.json` 변경 내역, 모델 카드, 라이선스, 구성요소 버전을 검토하세요. 이 명령은 사용할 파일을 고정합니다. 모델이 안전한지, 재배포할 수 있는지는 담당자가 판단해야 합니다.

다른 컴퓨터에서 복원하려면 검토한 프로젝트를 체크아웃하고 `KIT_PROJECT`와 `KIT_PINS`를 지정하세요. `pins/` 폴더를 비공개 경로로 전달해 `$KIT_PINS/` 아래에 놓고 `python3 -m releasekit fetch-models`를 실행합니다. MLflow라면 먼저 같은 `MLFLOW_TRACKING_URI`를 설정하세요. 모델 레지스트리에 접속하는 명령은 `pin-model`과 `fetch-models`뿐입니다. 두 명령은 `--auth`를 지정할 때만 환경 변수 `HF_TOKEN` 또는 `MLFLOW_TRACKING_TOKEN`을 사용합니다.

| 위치 | 담기는 내용 |
| --- | --- |
| 공개 ZIP과 SBOM | ZIP에 든 가중치, 가중치의 SHA-256, 검토한 모델 정보, `pin-sha256:` 값 |
| 비공개 `KIT_PINS` 폴더 | `pins/`에는 레지스트리의 모델 이름, 버전 또는 커밋, 원격 파일 경로, 라이선스 표기. `blobs/`에는 내려받은 가중치 |

**`KIT_PINS` 폴더는 공개하지 마세요.** 비공개 레지스트리에서 가져온 가중치도 릴리스 ZIP에 들어갑니다. 따라서 ZIP을 받는 사람은 모두 가중치도 받게 됩니다.

GitHub 워크플로는 모델 레지스트리에 접속하지 않습니다. 고정한 모델을 릴리스에 쓴다면 선택 입력 `model_pins`에 호출 저장소에 커밋한 저장 폴더의 경로를 지정하세요. 그 저장소를 읽을 수 있는 사람은 `pins/`의 기록도 볼 수 있습니다. 레지스트리 정보를 공개할 수 없다면 비공개 저장소를 사용하세요. 가중치는 `blobs/`나 `payload/`에 일반 파일로 커밋합니다. Git LFS 포인터는 사용할 수 없습니다. 로컬 모델만 쓰는 프로젝트는 호출 파일을 그대로 사용할 수 있습니다.

전체 예제와 다시 고정하는 방법, 복구 절차, 제한 사항은 [모델 레지스트리 가이드](docs/registry.md)에 있습니다.

## 4. 릴리스 후보에 서명하기

누가 서명했고 어떤 소스 커밋을 기록했는지 사용자가 확인해야 한다면 후보에 서명하세요. 서명 주체와 공개 범위를 기준으로 방식을 고릅니다.

| | 비공개 출처 증명 | GitHub 증명 |
| --- | --- | --- |
| 서명 주체 | 오프라인에 보관하는 자체 키 | GitHub Actions 워크플로. 키를 보관하지 않습니다. |
| 사용 조건 | 로컬 또는 GitHub에서 만든 후보 | 공개 저장소는 현재 제공되는 모든 GitHub 요금제에서 사용할 수 있습니다. 비공개·내부 저장소는 GitHub Enterprise Cloud가 필요합니다. |
| 공개 기록 | 없음. 키트는 서명 파일을 업로드하지 않습니다. | **공개 저장소의 서명은 공개 로그에 영구히 남습니다.** 비공개 저장소는 공개 로그가 없는 GitHub 자체 서비스를 사용합니다. |
| 검증 명령 | `verify-attestation`, 오프라인 | `gh attestation verify`, 네트워크 필요 |
| 설정 방법 | [비공개 출처 증명](docs/provenance.md) | [GitHub 증명 워크플로](docs/github.md#sign-candidates-with-github-attestations) |

비공개 출처 증명에는 Cosign v3.1.7이 필요합니다. 정확한 버전 태그를 체크아웃하고 변경 사항이 없는 제품 저장소에서 실행하세요. 개인키는 저장소, CI, 내부 증적 디렉터리 밖에 보관합니다. `attest`를 실행할 때만 [화면에 표시되지 않도록 암호를 입력](docs/provenance.md#3-create-a-test-key)한 뒤 `export COSIGN_PASSWORD`로 전달합니다. 아래 명령은 `KIT_PROJECT`에 지정한 프로젝트를 사용합니다. 다중 저장소 릴리스라면 명령 이름 앞에 `--sources`와 `--repos`를 지정하세요.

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

`attest`는 ZIP 옆에 `.sigstore.json` 서명 파일을 만들며 기존 파일을 덮어쓰지 않습니다. 후보 생성, 서명, 검증에는 같은 버전의 키트를 사용하세요. GitHub에서 만든 후보라면 `local`을 검토한 키트의 `OWNER/KIT@COMMIT`으로 바꾸고 커밋 SHA 40자리를 모두 적습니다. 서명하려면 후보의 내부 증적도 필요합니다. [암호화한 사본을 보관](docs/github.md#evidence-and-approval)하고 서명할 컴퓨터에서 복호화하세요.

검증할 때는 후보를 만든 것과 같은 버전의 키트, Cosign v3.1.7, ZIP, 서명 파일, 태그를 체크아웃한 제품 저장소를 준비합니다. 다중 저장소 제품은 지정된 커밋이 있는 구성요소 저장소도 미리 복제하세요. [고정한 모델](#모델-레지스트리의-가중치-고정하기)이 있으면 서명과 검증 모두 `payload/`나 `KIT_PINS` 폴더에 가중치가 있어야 합니다. 검증은 내부 증적 없이 오프라인으로 할 수 있습니다. 공개키는 ZIP과 다른 신뢰할 수 있는 경로로 받으세요. 저장소, 태그, 빌더 값은 릴리스 검토 기록에서 가져옵니다.

키트나 소스 저장소에 접근할 수 없는 수신자도 [Cosign으로 서명과 ZIP 해시를 검증](docs/provenance.md#verify-with-cosign-alone)할 수 있습니다. 이 경우 명시된 파일명, 저장소, 태그, 커밋, 빌더는 신뢰할 수 있는 배포 기록과 직접 대조해야 합니다.

**배포 승인은 별도 절차입니다.** 서명을 검증하면 키 보유자나 GitHub 워크플로가 어떤 ZIP에 대해 어떤 출처 정보를 기록했는지 확인할 수 있습니다. 스캔 결과, 모델과 데이터의 사용 권한을 검토하고 배포를 승인하는 일은 담당자가 해야 합니다. 이 키트는 SLSA 등급을 주장하지 않습니다. [서명의 신뢰 범위](SECURITY.md#signing-trust)도 확인하세요.

## 5. 여러 프로젝트에서 GitHub Actions 공유하기

공통 키트의 검토된 커밋을 GitHub.com에 두고, 각 제품 저장소는 필요한 호출 파일만 사용합니다.

| 제품 저장소에 복사할 파일 | 역할 |
| --- | --- |
| [templates/caller.yml](templates/caller.yml) | PR 검사, 버전 태그 검증, 릴리스 후보 생성, 후보 아티팩트 ID 확인 |
| [templates/caller-attested.yml](templates/caller-attested.yml) | 선택 사항. 태그로 만든 후보에 GitHub 증명으로 서명. [설정 순서](docs/github.md#sign-candidates-with-github-attestations)에 따라 `caller.yml`의 태그 트리거를 먼저 제거 |
| [templates/caller-monitor.yml](templates/caller-monitor.yml) | 지원 중인 공개 SBOM을 매주 월요일 한국 시간 13시 17분에 재검사하도록 예약 |

1. `caller.yml`과 `caller-monitor.yml`을 제품 저장소의 `.github/workflows/` 아래로 복사합니다. 예시의 조직·저장소와 커밋 자리표시자를 실제 키트 저장소와 검토된 40자리 커밋 SHA로 바꿉니다.
2. 단일 프로젝트라면 `project`에 프로젝트 디렉터리를 지정합니다. 여러 저장소를 결합한다면 `sources`에 제품 저장소 안의 `product/sources.json` 같은 경로를 지정합니다. 공통 정책은 그 파일과 같은 디렉터리에 둡니다.
3. 각 구성요소 저장소에는 `component.json`과 `files/`를 함께 커밋합니다. `python3 -m releasekit export-component runtime --dest out/app-input`으로 예제 형식을 확인할 수 있습니다. 제품 명세는 구성요소별로 출처와 커밋을 고정합니다.
4. 주간 재검사를 쓰려면 제품 저장소에 `supported/index.json`을 만들고 배포한 SBOM과 해시를 등록합니다. 초기 빈 목록 `{}`은 경고를 표시합니다. 운영 환경에서는 `python3 -m releasekit monitor --require-enrolled`로 미등록 상태를 실패 처리할 수 있습니다.
5. 첫 모니터링은 별도 테스트 저장소에서 확인합니다. 테스트 후보의 SBOM은 그 저장소의 `supported/`에만 등록하고 운영 지원 목록에는 넣지 마세요. 로그의 `Supported releases scanned: N`이 `supported/index.json`의 항목 수와 같아야 합니다. 이 줄은 등록된 릴리스가 모두 통과했을 때만 나옵니다. v0.2.0과 v0.2.1은 이 줄을 출력하지 않습니다.

선택 입력 `candidate_on_tag`의 기본값은 `true`이며 기존 호출 파일은 그대로 동작합니다. `false`로 지정하면 태그 푸시에서 후보를 만들지 않고 `artifact_id`를 비워 둡니다. PR, 브랜치 푸시, 수동 실행에서는 검사와 스캔만 수행합니다. v0.2.0과 v0.2.1은 이 입력을 지원하지 않으므로 [버전별 차이](docs/github.md#differences-from-v020-and-v021)를 확인하세요.

### 비공개 키트를 조직 안에서 공유하기

재사용 워크플로는 [`$/` 참조](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsuses)로 자신과 같은 커밋의 키트를 준비합니다. GitHub.com에서만 동작하며 개인 액세스 토큰(PAT)이나 배포 키가 필요 없습니다. v0.2.0과 v0.2.1은 이 방식을 쓰지 않으므로 다른 저장소에서 호출하려면 키트가 공개되어 있어야 합니다.

키트가 비공개라면 키트 저장소의 **Settings → Actions → General → Access**에서 조직 내 저장소의 접근을 허용합니다. 이 설정은 조직의 다른 비공개 저장소에 적용되므로 모두 신뢰할 수 있을 때만 켜세요. [GitHub 안내](https://docs.github.com/en/actions/how-tos/reuse-automations/share-with-your-organization)에 따르면 호출하는 저장소의 외부 협력자도 키트에 간접적으로 접근하고 실행 로그를 볼 수 있습니다. 공개 저장소는 비공개 키트를 호출할 수 없습니다.

이 설정은 키트에만 적용됩니다. `sources.json`의 구성요소는 인증 없이 가져오므로 공개 저장소에 있어야 합니다.

### 후보를 배포 작업에 넘기기

`templates/caller.yml`의 `handoff` 작업은 후보의 아티팩트 ID 형식만 확인하며 배포하지 않습니다. 배포 작업을 따로 추가한다면 `needs: handoff`를 지정하고 `needs.handoff.outputs.artifact_id`를 사용하세요. 배포 작업에서 ZIP 체크섬과 담당자 승인을 별도로 확인해야 합니다. `candidate_on_tag: false`이면 `handoff`를 건너뜁니다. 자세한 조건은 [후보 전달 안내](docs/github.md#hand-off-a-candidate)에 있습니다.

### 제품 저장소의 선택 설정

GitHub Actions의 저장소 변수에 다음 값을 설정합니다.

| 변수 | 값과 동작 |
| --- | --- |
| `KIT_APPROVED_SOURCES_SHA256` | 별도로 검토한 `sources.json`의 SHA-256 소문자 64자입니다. 값이 다르거나 단일 저장소 모드로 바뀌면 후보 생성을 중단합니다. 로컬에서 `attest`와 `verify-attestation`을 실행할 때도 같은 값을 환경 변수로 지정하면 두 명령 모두 이를 확인합니다. |
| `KIT_EVIDENCE_PUBLIC_KEY` | 검토팀의 ASCII 형식 OpenPGP 공개키 전문입니다. 태그 검사와 모니터링의 내부 증적을 암호화해 별도 아티팩트로 저장합니다. 개인키는 검토팀이 오프라인으로 보관합니다. |
| `KIT_REQUIRE_ENROLLED` | `true`로 설정하면 기본 호출 워크플로와 호출 템플릿에서 빈 지원 목록을 실패 처리합니다. |

승인 해시를 지정하지 않은 다중 저장소 후보는 경고를 내고 영수증에 `sources_pin_verified: false`를 남깁니다. 해시 일치는 명세가 검토본과 같다는 뜻입니다. 검토자의 신원과 승인 권한은 별도로 확인해야 합니다.

공개키를 설정하지 않으면 내부 증적은 작업 종료 시 사라집니다. 공개키가 잘못되어 암호화에 실패하면 후보를 업로드하지 않습니다. 암호화된 아티팩트도 저장소 읽기 권한이 있는 사람이 내려받을 수 있습니다. 보관 기한 내에 보호된 저장소로 옮기고 [복원 방법](docs/github.md#evidence-and-approval)을 확인하세요.

외부 저장소에서 호출하는 예시는 GitHub.com의 공개 키트 또는 조직 안에서 공유한 비공개 키트와 공개 구성요소용입니다. 레지스트리 모델은 로컬에서 고정한 뒤 [`model_pins`](#모델-레지스트리의-가중치-고정하기)로 전달합니다. Git LFS 포인터, 미리 빌드되지 않은 소스의 자동 빌드와 구성요소 배포자의 서명 검증은 별도 연동이 필요합니다. 자세한 사항은 [다중 저장소 가이드](docs/multi-repo.md)와 [GitHub 가이드](docs/github.md)에 있습니다.

## 6. 누가 무엇을 확인하나요?

| 역할 | 확인할 사항 |
| --- | --- |
| 앱 개발자 | 배포한 라이브러리와 버전, 라이선스, 취약점 수정 |
| ML·데이터 담당자 | 모델 출처와 가중치 해시, 데이터 사용 권한, 평가 결과와 한계 |
| AI 플랫폼 엔지니어 | 공통 스캔 도구와 CI, 재현 가능한 패키징, 운영 배포 기록 |
| 보안 검토자 | 위험 등급, 기간이 정해진 예외, 비공개 신고와 사고 대응 |
| 릴리스 유지관리자 | 최종 배포 범위, 서명 키 보관, 승인, 배포 후 지원 버전 관리 |

소규모 프로젝트에서는 한 사람이 여러 역할을 맡아도 됩니다. 특히 보안 예외를 승인할 때는 다른 검토자를 두는 것을 권장합니다. 상세한 역할표와 운영 예시는 [운영 가이드](docs/operations.md)를 참고하세요.

호스팅 서비스는 이미지 다이제스트, 모델 리비전, 실제 배포 설정을 배포 기록에 함께 남기세요. 외부 API로만 호출하는 모델은 제공자와 모델 식별자, 데이터 전송 조건을 별도 기록합니다. 레지스트리 연동은 모델 구성요소마다 `json`, `safetensors`, `onnx`, `gguf` 형식의 완전한 가중치 파일 하나를 지원합니다. 이 도구는 운영 환경 자동 조회, 모델의 악성 동작 탐지, 법적 적합성 판정을 수행하지 않습니다.

## 7. v0.5.0 검증 방법

`python3 -m unittest discover -s tests -v`를 실행하세요. 태그 테스트는 임시 Git 저장소에서 실제 릴리스 스크립트와 CLI를 실행합니다. 제품 태그 불일치, 후보 생성 비활성화, 스캔 실패, 잘못된 아티팩트 ID도 검사합니다. 스캐너 응답은 테스트용 데이터를 사용합니다. 레지스트리 테스트도 합성 데이터를 사용하며 Hugging Face나 외부 MLflow 서버에 접속하지 않습니다.

실제 서명 테스트는 기본 실행에서 건너뜁니다. 함께 실행하려면 검증된 Cosign v3.1.7을 `PATH`에 등록하고 `KIT_TEST_COSIGN=1`을 설정하세요. 설치 스크립트는 Linux x86_64용이며 네트워크가 필요합니다. 서명 테스트는 일회용 키로 오프라인에서 실행합니다.

```bash
mkdir -p out
bash tools/install-cosign.sh "$PWD/out/cosign"
export PATH="$PWD/out/cosign:$PATH"
KIT_TEST_COSIGN=1 python3 -m unittest discover -s tests -v
```

GitHub에서 처음 연결할 때는 [실행 순서와 기대 결과](docs/validation.md)를 따르세요. 호출 저장소에서 내려받은 ZIP, 체크섬, SBOM을 확인하고 `handoff`에 기록된 ID를 실제 아티팩트 ID와 대조합니다. 테스트용 SBOM 한 건을 등록한 뒤 모니터링 로그에 `Supported releases scanned: 1`이 표시되는지도 확인합니다.
