# 워커 노드 관리 컴포넌트 식별

KernelDump의 커널 메타데이터로 kubelet·kube-proxy 후보를 찾고, 역할을 뒷받침하는 근거·불일치·미확보 항목을 저장한다. containerd·CRI-O는 컨테이너 런타임으로, containerd-shim-runc-v2는 보조 프로세스로 구분한다.

## 실행

현재 독립 `kernel-analyzer` 디렉터리에서 실행한다. 먼저 이 분석기에서 실험하며, KKudroK 통합은 후속 작업이다. 이전 KKudroK 적용분은 복원했다.

```sh
python3 -m kernel_analyzer components \
  --case /path/to/KernelDump \
  --symbols /path/to/kernel.json \
  --output /path/to/new-output

python3 -m kernel_analyzer.components_output --results /path/to/new-output
python3 -m kernel_analyzer.components_output --results /path/to/new-output --component kubelet --detail
python3 -m kernel_analyzer.components_output --results /path/to/new-output --pid 1234 --json
```

- `components`는 KernelDump schema 2와 일치하는 커널 ISF를 사용한다. 수집 manifest에 node·boot ID가 있어야 하며 PodDump나 PID 지정 없이 노드 전체를 탐색한다.
- 기존 모드 및 `all`의 분석 범위는 유지한다. `components`를 명시적으로 실행한다.
- 역할 필터 값은 `kubelet`, `kube-proxy`, `containerd`, `crio`, `containerd-shim-runc-v2`이다. 저장 조회에 `--limit`, `--offset`을 사용할 수 있다.
- 추출·조회 종료 코드는 complete=0, partial=2, failed=1이다. 식별을 요청하지 않은 저장 결과는 `not_requested`, 전체 건수는 `null`, 조회 종료 코드는 1이다.

## 판정 의미

| 상태 | 의미 |
| --- | --- |
| `candidate` | 이름 또는 실행 파일 참조가 일치하지만 역할 보강 근거가 부족함 |
| `supported` | 실행 파일 참조와 같은 프로세스 인스턴스의 소유 리스너가 지원 규칙과 일치함 |
| `conflicting` | 이름과 실행 파일 참조 등이 다른 역할을 가리킴 |

`supported`는 공식 바이너리 인증이나 정상성 판정이 아니다. `conflicting`도 악성 판정이 아니며 wrapper·multicall·이름 변경 등 여러 원인이 가능하다. 이름만 바뀐 프로세스나 특정 포트로 접속하는 클라이언트를 서버로 확정하지 않는다.

초기 보강 규칙은 kubelet의 TCP 10250 또는 `/var/lib/kubelet/device-plugins/kubelet.sock`, kube-proxy의 TCP 10256, containerd·CRI-O의 기본 UNIX 서버 소켓이다. 실행 파일 경로가 완전하게 복구되고, 같은 프로세스의 FD가 해당 LISTEN 소켓을 소유한 경우에만 적용한다. 사용자 지정 포트·경로에서는 후보와 실제 endpoint를 그대로 남긴다. shim은 초기 버전에서 보조 프로세스 후보로 제공한다.

런타임의 `kubernetes_context`는 기본적으로 `unknown`이다. 역할 근거를 확보한 kubelet과 런타임 양쪽의 소켓 소유자·프로세스 인스턴스·상호 UNIX peer 포인터가 확인될 때만 `kubelet_peer_observed`로 표시한다. 이는 CRI 요청 내용이나 성공의 증명이 아니다.

규칙 근거: [Kubernetes 기본 포트](https://kubernetes.io/docs/reference/networking/ports-and-protocols/), [kubelet 파일·소켓](https://kubernetes.io/docs/reference/node/kubelet-files/), [containerd 설정](https://github.com/containerd/containerd/blob/main/docs/man/containerd-config.toml.5.md), [CRI-O 설정](https://github.com/cri-o/cri-o/blob/main/docs/crio.conf.5.md).

## 저장 결과와 출처

```text
components/inventory.json     전체 관찰 프로세스와 실행 파일 참조
components/network.json       후보 프로세스의 소켓 메타데이터 (추출 성공 시)
components/components.json    역할 판정, 근거, 누락, 관찰 범위
```

하위 인벤토리와 판정 보고서는 schema 1이며, 네트워크는 기존 추출 API의 raw schema 1을 보존한다. 각 판정의 `source_refs`에 상대 보고서 경로와 JSON pointer가 있다. 인벤토리에는 task·실행 파일 포인터와 경로 바이트의 주소·확보 범위를 포함한다. PID만으로 연결하지 않고 동일 입력 해시·node·boot ID·PID·시작 시각·task 주소를 확인한다.

`result.json`의 `modules.components.artifacts`에 각 보고서의 크기와 SHA-256을 저장한다. `components_output`은 원본 덤프를 다시 열지 않으며, 저장 후 변경된 보고서를 거부한다. `--detail`로 상세 근거를, `--json`으로 조회 결과와 coverage를 확인할 수 있다. 결과 폴더를 옮겨도 상대 경로 참조는 유지된다. 해시는 저장 이후의 변경 탐지용이며 서명이나 진품 인증은 아니다. 예전 결과에 식별 보고서가 없거나 식별을 요청하지 않았다면 이를 별도 상태로 표시한다.

`complete`는 해당 분석의 관찰 범위 내 추출 상태다. 모든 역할이 `supported`이거나 노드의 모든 프로세스를 확보했다는 의미가 아니다. 미분류 프로세스는 inventory에 남으며 기본 components 목록에는 후보만 표시한다.

## 범위와 한계

- K3s 및 control plane 컴포넌트의 전용 식별 규칙은 없다. 다른 배포판에 포함된 일반 런타임도 관찰된 이름·실행 파일에 동일 규칙을 적용한다.
- kube-proxy가 없는 구성을 이상으로 판정하지 않는다. 원격 endpoint를 로컬 API Server 프로세스로 표시하지 않는다.
- `init_task.tasks`에서 도달 가능한 프로세스 리더를 탐색한다. 숨겨진/종료된 프로세스 탐색은 포함하지 않는다.
- argv, 환경변수, 설정 파일 본문, 소켓 payload, 실행 파일 전체 바이트를 새로 복구하지 않는다. KernelDump 수집 정책은 변경하지 않았다.
- 필드 또는 주소 범위가 빠졌거나 탐색·소켓 디코딩이 실패하면 부분 결과와 미확보 원인을 남긴다. 빠진 바이트를 0이나 부재로 대체하지 않는다.
- 실행 파일 참조의 완전한 경로를 복구할 수 없는 경우, 이름 변경·미지원 wrapper·다른 shim 구현은 식별이 제한된다. 현재 커널 추출기의 Linux/x86-64 및 심볼 지원 범위를 따른다.

## 검증

컴포넌트 테스트 3개 파일(`test_components.py`, `test_component_views.py`, `test_component_capture.py`)은 로컬에만 유지하며 Git 추적에서 제외한다. 아래 수집본 회귀 테스트 명령은 해당 로컬 파일이 있는 환경에서 실행한다.

자동 테스트는 역할별 소유 리스너, 이름 위장, 원격 포트 오인, PID 재사용, 다른 입력의 증거 결합, 누락·실패, 런타임 관계, CLI·저장 조회·무결성을 확인한다.

기존 Linux 6.8.0-142-generic KernelDump에서도 노드 리더 150개와 실행 파일 참조를 복구하고 실제 CLI 및 저장 조회를 실행했다. 이 수집본은 K3s 실험 자료이므로 일반 Kubernetes 워커의 kubelet·kube-proxy 식별을 검증한 것으로 보지 않는다. 이 수집본에서는 `comm=containerd`이지만 실행 파일은 k3s인 PID를 `conflicting`으로, 별도 실행 파일이 있는 shim 3개를 보조 후보로 반환했다.

일반 Kubernetes 워커 및 CRI-O에 대한 별도 실제 수집 검증은 아직 수행하지 않았다. 정상 역할의 양성 사례는 자동 테스트의 통제된 아티팩트로 검증했다.

```sh
python3 -m unittest discover -q
```

기존 K3s 수집본의 추출 회귀 테스트를 함께 실행하려면 다음 환경 변수를 지정한다. 이 테스트는 해당 기록의 PID·프로세스 수를 정답으로 사용한다.

```sh
KERNEL_ANALYZER_COMPONENT_CAPTURE=inputs/k8s-20261112-232129/kerneldump \
KERNEL_ANALYZER_COMPONENT_ISF=../test/cri_20261112_213700/symbols/kernel.json \
python3 -m unittest test_component_capture -q
```

독립 CLI 실험 결과: `outputs/components-standalone-20261113-final/result.json`. 이전 KKudroK 실험 결과는 `experiments/component-identification-migration/previous-kkudrok-results/`에 보존했다. 이 결과와 독립 분석기의 판정·관찰 근거·coverage는 같으며, 원본 참조 41개를 저장 보고서에서 다시 확인했다. 경로와 프로세스 입력 식별자만 독립 결과 형식에 맞췄다.

최종 검증: 실제 수집본 회귀 검사를 포함한 unittest 231개 통과, KKudroK 복원 후 기존 pytest 256개 통과. 추가 코드·테스트의 Ruff 검사와 CLI의 F 검사 및 diff 공백 검사를 통과했다. 독립 코드 검토와 Ponytail 검토에서 수정 필요 사항은 없었다. 검증 기록은 `experiments/component-identification-migration/verification.json`에 보존한다.
