# kernel-analyzer

KernelDump로 수집한 Linux 커널 메모리에서 프로세스의 소속, 열린 파일, 소켓, 메모리 구간과 현재 커널 호출을 읽는 분석 스크립트입니다. 프로세스가 참조하는 파일·소켓·파이프와 입출력 버퍼에 내용이 남아 있으면 그 바이트와 출처도 제공합니다.

기능별로 나눈 원본 모듈을 각각 실행할 수 있고, 전체 기능을 한 번에 실행할 수도 있습니다. 원본에서 생성한 단일 실행 스크립트도 제공합니다. 분석 결과는 다른 도구에서 읽을 수 있는 JSON으로 저장하며, 선택하면 터미널에서도 관계를 확인할 수 있습니다.

## 주요 기능

| 기능 | 제공하는 정보 |
|---|---|
| 프로세스 식별 | 이름, 노드 PID·부모 PID, 컨테이너 내부 PID, PID namespace 번호, cgroup, Pod UID, 컨테이너 ID |
| 파일 | 열린 파일 번호(FD), 경로, 같은 열린 파일의 보유자, 같은 파일을 메모리에 연결한 프로세스 |
| 네트워크 | TCP·UDP·UNIX 소켓, 주소·포트·상태, 상대 소켓과 보유자, NAT 기록에 따른 연결 후보 |
| 메모리 | 프로세스의 메모리 구간, 같은 주소 공간의 보유자, 선택한 경우 실제 물리 페이지 공유 |
| 커널 호출 | 스레드별 저장 레지스터, 확인한 호출과 인자, 커널 함수 경로, 현재 FD와 요청 버퍼의 연결 |
| 전달·등록 자원 | UNIX 소켓에서 전달 대기 중인 파일과 io_uring에 등록된 파일 |
| 실행 문맥 | 실행 파일, 실행 가능한 메모리 구간, 현재 ptrace 연결 |
| 내용 읽기 | 파일 캐시, 소켓 큐, 파이프, 확인한 현재 입출력 버퍼의 바이트·원본 위치·누락 상태 |

PID는 노드에서 프로세스를 구분하는 번호이고, TID는 프로세스 안의 작업 흐름인 스레드를 구분하는 번호입니다. FD는 프로세스가 열린 파일이나 소켓을 가리킬 때 쓰는 번호입니다.

## 파일 구성

```text
README.md
tests/
  test_feature_execution.py
tools/
  lib/
    process_relations/
      analysis_contracts.py
      kernel_io.py
      process_identity.py
      process_network.py
      process_files.py
      memory_context.py
      process_activity.py
      process_pending.py
      process_execution.py
      process_output.py
      analysis_pipeline.py
      process_relations.py
      build.py
  scripts/
    process_relations.py
```

| 원본 모듈 | 역할 |
|---|---|
| `analysis_contracts.py` | 기능 사이에 주고받는 자료 형식과 공통 호출 정보 |
| `kernel_io.py` | 덤프·ISF 읽기, 주소 변환, 읽기 범위와 예산 관리 |
| `process_identity.py` | 프로세스·스레드 식별, Pod·컨테이너 소속, 수집 기록 대조 |
| `process_network.py` | 소켓, 통신 상대, NAT, 소켓 내용 읽기 |
| `process_files.py` | 파일·FD·보유자·파일 매핑, 파일 캐시 내용 읽기 |
| `memory_context.py` | 메모리 구간과 주소 공간, 선택 물리 공유 분석 |
| `process_activity.py` | 현재 커널 호출·대기·인자, 파이프와 요청 버퍼 내용 읽기 |
| `process_pending.py` | 전달 대기 파일과 등록 자원 |
| `process_execution.py` | 실행 파일·실행 매핑·ptrace 연결 |
| `process_output.py` | JSON 구성, 저장 결과 조회, 터미널 표시 |
| `analysis_pipeline.py` | 분석 순서, 대상 범위, 덤프 열기와 닫기 |
| `process_relations.py` | 공개 함수와 명령행 진입점 |
| `build.py` | 위 12개 모듈에서 단일 실행 스크립트 생성 |

덤프, ISF, 수집 기록, 분석 결과와 과거 비활성 모듈은 포함하지 않습니다.

## 실행 환경과 입력

Python 3와 표준 라이브러리를 사용합니다. 별도 패키지 설치나 Volatility 설치는 필요하지 않습니다.

분석 대상은 Linux x86-64입니다. 커널마다 내부 자료 배치가 다르므로, 모든 Linux 버전을 지원한다고 가정하지 않습니다. 다음 입력은 별도로 준비합니다.

- **커널 덤프**: KernelDump가 수집한 LiME 형식 파일입니다.
- **ISF**: 해당 커널의 자료 이름·크기·저장 위치를 설명하는 파일입니다. `.json`, `.json.xz`, `.json.gz`를 읽습니다.
- **분석 대상**: PodDump의 schema 2 `manifest.json` 또는 노드 PID를 지정합니다. PodDump 기록을 주면 실행 식별 정보를 커널과 대조합니다.

커널 덤프 옆에 원래의 `manifest.json`이나 `collection.json`이 있으면 함께 유지합니다. 분석기는 이 기록에서 수집 정보와 가능한 해시 검증 근거를 읽습니다. Core 파일은 이 스크립트의 직접 입력이 아닙니다.

## 전체 실행

아래 명령은 저장소 최상위 폴더에서 실행합니다. `inputs`는 사용자가 준비한 입력 경로의 예시이며, 저장소에 포함된 폴더가 아닙니다.

PodDump 수집 대상을 분석하고 JSON을 저장합니다.

```powershell
python tools/scripts/process_relations.py -s inputs/isf.json.xz -f inputs/kernel.lime -m inputs/poddump/manifest.json -o outputs/relations.json
```

수집 기록 대신 노드 PID를 직접 지정할 수도 있습니다. 이 경우 PodDump 기록과의 대조를 수행한 것으로 해석하지 않습니다.

```powershell
python tools/scripts/process_relations.py -s inputs/isf.json.xz -f inputs/kernel.lime --pid 7306 -o outputs/relations.json
```

JSON을 저장하면서 터미널에 관계를 표시하려면 `--tree`를 붙입니다.

```powershell
python tools/scripts/process_relations.py -s inputs/isf.json.xz -f inputs/kernel.lime -m inputs/poddump/manifest.json -o outputs/relations.json --tree
```

기본 상세 분석은 지정한 대상에 한정됩니다. 같은 자원의 보유자를 찾기 위해 노드의 FD·메모리 구간 목록을 탐색하지만, 주변 프로세스의 상세 결과를 모두 출력하지는 않습니다.

## 기능별 실행

네트워크 모듈을 직접 실행하면 네트워크 정보만 출력합니다. 아래 예시의 PID는 실제 분석할 노드 PID로 바꿉니다.

```powershell
python tools/lib/process_relations/process_network.py -s inputs/isf.json.xz -f inputs/kernel.lime --pid 7306 -o outputs/network.json
```

같은 방식으로 각 기능을 실행할 수 있습니다. 모든 기능 모듈은 `-s`, `-f`, `-m` 또는 `--pid`, `-o`, `--tree`를 같은 뜻으로 받습니다. `-o`를 생략하면 JSON을 터미널로 출력합니다. `--tree`와 `-o`를 함께 쓰면 터미널에는 선택 기능의 관계를 표시하고 JSON은 파일로 저장합니다.

| 기능 | 직접 실행할 파일 | 결과에 포함하는 정보 |
|---|---|---|
| 프로세스 식별 | `tools/lib/process_relations/process_identity.py` | 대상 식별 정보와 부모·자식 관계 |
| 네트워크 | `tools/lib/process_relations/process_network.py` | 소켓·상대·NAT 관계와 소켓 큐 내용 |
| 파일 | `tools/lib/process_relations/process_files.py` | 열린 파일·파이프·보유자·파일 매핑과 파일 캐시·파이프 내용 |
| 메모리 | `tools/lib/process_relations/memory_context.py` | 주소 공간·메모리 구간·보유자와 선택 물리 공유 |
| 현재 커널 호출 | `tools/lib/process_relations/process_activity.py` | 스레드·호출·인자·현재 자원 연결·버퍼 구간과 요청 버퍼 내용 |
| 전달·등록 자원 | `tools/lib/process_relations/process_pending.py` | 전달 대기 파일·등록 슬롯과 참조 파일의 캐시·파이프 내용 |
| 실행 문맥 | `tools/lib/process_relations/process_execution.py` | 실행 파일·실행 매핑·ptrace와 참조 파일의 캐시·파이프 내용 |

파일 모듈만 실행하는 예시입니다.

```powershell
python tools/lib/process_relations/process_files.py -s inputs/isf.json.xz -f inputs/kernel.lime -m inputs/poddump/manifest.json -o outputs/files.json --tree
```

각 실행에는 대상 식별 정보, 입력 출처, 읽기 범위와 오류도 함께 남습니다. 선택하지 않은 상세 분석은 실행하지 않습니다. 다만 선택 기능을 읽는 데 필요한 공통 작업은 수행합니다. 예를 들어 네트워크 분석은 소켓의 보유자를 찾기 위해 프로세스와 FD 목록을 읽고, 파일 분석은 파일 매핑을 찾기 위해 메모리 구간 목록을 읽습니다. 현재 호출 분석은 해당 호출이 참조한 자원만 결과에 연결합니다.

파일·메모리·호출 분석에서 물리 페이지 공유까지 대조하려면 `--physical-sharing`을 추가합니다. 기본 실행은 물리 페이지 전수 대조를 하지 않습니다.

기능 모듈의 직접 실행에는 같은 원본 폴더의 공통 모듈이 필요합니다. 파일 하나만 전달하려면 생성된 `tools/scripts/process_relations.py`를 사용하고 `--feature`로 기능을 선택합니다.

```powershell
python tools/scripts/process_relations.py --feature network -s inputs/isf.json.xz -f inputs/kernel.lime --pid 7306 -o outputs/network.json
```

`--feature` 값은 `identity`, `network`, `files`, `memory`, `activity`, `pending`, `execution`, `all`입니다. 생략하거나 `all`을 지정하면 전체 분석을 실행합니다. 원본의 전체 진입점인 `tools/lib/process_relations/process_relations.py`도 같은 선택 인자를 받습니다. 기능 모듈을 직접 실행할 때는 실행한 파일로 기능이 정해지므로 `--feature`를 받지 않습니다.

## 선택 인자

| 선택 인자 | 의미 |
|---|---|
| `--feature network` | 전체 진입점에서 네트워크 기능만 선택. 기본값 `all` |
| `--pid 7306 7307` | 노드 PID 선택. `-m`과 함께 쓰면 수집 기록으로 확인한 대상 안에서 선택 |
| `--depth 1` | 관계로 연결된 주변 프로세스의 상세 분석 확장. 기본값 0 |
| `--physical-sharing` | 사용자 페이지 표를 추가로 읽어 실제 물리 페이지 공유 대조 |
| `--no-contents` | 파일·소켓·파이프·입출력 버퍼의 내용 읽기 생략 |
| `--max-content-bytes 1048576` | 자원당 내용 읽기 예산. 기본 1MiB |
| `--max-total-content-bytes 33554432` | 전체 내용 읽기 예산. 기본 32MiB |
| `--max-content-nodes 4096` | 내용 목록·트리 탐색 한도. 기본 4,096항목 |
| `--no-cache` | 해석·주소 찾기 캐시 사용 안 함 |
| `--stats` | 실행 통계를 표준 오류로 출력 |
| `--evidence-output outputs/evidence.json` | 일반 JSON과 별도로 내부 읽기 근거 저장 |
| `--help` | 전체 인자 확인 |

내용 읽기 예산에는 실제 읽기를 시도했다가 실패한 바이트도 포함됩니다. LiME 헤더로 이미 미수집임을 확인한 범위는 예산에서 제외합니다. 기본 캐시는 운영체제의 임시 폴더 아래 `kkudrok_process_relations`에 저장하며, `--cache-dir`로 위치를 바꿀 수 있습니다.

종료값 `0`은 분석 완료, `2`는 부분 누락이 있는 결과, `1`은 실행 중 오류입니다. 명령 인자가 잘못된 경우에도 `2`로 종료될 수 있으므로 오류 메시지와 결과 파일을 함께 확인합니다.

## JSON 결과와 조회

일반 출력은 `schema_version: 7`입니다. 프로세스별 관측, 공통 자원, FD 연결, 내용과 탐색용 색인을 제공합니다. 같은 자원 본문은 공유하고, 서로 다른 관측값은 해당 프로세스의 기록에 유지합니다.

개별 실행에는 `analysis_feature`에 선택 기능을 기록합니다. 프로세스별 결과에서 선택하지 않은 항목은 생략합니다. 예를 들어 네트워크 실행에는 `network`가 있고 `threads`나 `address_spaces`는 없습니다. 선택 기능에 필요한 공통 자원과 원문 참조는 유지합니다. 전체 실행의 기존 JSON 구조는 유지합니다. `--raw`와 `--evidence-output`은 내부 진단 자료이며, 개별 기능의 일반 JSON과 구분합니다.

저장 결과를 Python에서 조회할 때는 배포 스크립트를 불러옵니다. 다음 예시는 저장소 최상위에서 실행하며, PID와 FD는 실제 결과에 맞게 바꿉니다.

```python
import json
import sys

sys.path.insert(0, "tools/scripts")
import process_relations as analyzer

with open("outputs/relations.json", encoding="utf-8") as stream:
    data = json.load(stream)

view = analyzer.resolve_fd(data, host_pid=7306, fd=3)
for match in view["matches"]:
    use = analyzer.resolve_pointer(data, match["use_ref"])
    resource = analyzer.resolve_file(data, use, pid=7306)
    print(resource["file_address"])

contents = analyzer.resolve_contents(data, host_pid=7306, fd=3)
for ref in contents["resource_refs"] + contents["buffer_refs"]:
    record = analyzer.resolve_pointer(data, ref)
    spans = analyzer.content_spans(record)
```

| 함수 | 조회 목적 |
|---|---|
| `resolve_fd` | PID·FD에서 해당 프로세스의 자원 연결 조회 |
| `resolve_file` | 사용 기록에서 공통 자원과 개별 관측값 읽기 |
| `resolve_resource` | 실제 file 주소에서 보유자·매핑·사용 기록 조회 |
| `resolve_resource_links` | 저장된 자원 참조를 양방향으로 조회 |
| `resolve_thread`, `resolve_call` | PID·TID에서 스레드 값과 현재 호출의 연결 조회 |
| `resolve_fields`, `resolve_pointer` | 필드별 원문 위치와 그 위치의 값 조회 |
| `find_memory_regions` | 같은 주소 공간에서 요청 범위와 겹치는 메모리 구간 조회 |
| `resolve_contents` | 파일·FD·프로세스·스레드에서 내용 기록의 위치 조회 |
| `content_spans` | 연속해서 확보한 바이트 구간 조회 |
| `socket_streams` | TCP 순서에 따른 송수신 흐름과 누락·충돌 조회 |

조회 함수는 저장 JSON을 읽으며 덤프를 다시 분석하지 않습니다. 원문 위치는 `/processes/7306/threads/0`처럼 JSON 안의 위치를 가리키는 문자열입니다. 다른 수집본의 주소와 PID를 연결할 때는 덤프 해시와 실행 식별 정보를 먼저 확인합니다.

## 수정과 배포 파일 생성

기능을 수정할 때는 `tools/lib/process_relations/`의 담당 모듈을 수정합니다. `tools/scripts/process_relations.py`는 생성 파일이므로 직접 수정하지 않습니다.

원본을 수정한 뒤 다음 명령으로 배포 파일을 다시 만듭니다.

```powershell
python tools/lib/process_relations/build.py
python -I -S tools/scripts/process_relations.py --help
```

생성 도구는 내부 모듈의 포함 여부와 의존 순서를 검사합니다. 생성한 파일은 원본 폴더나 다른 Python 파일 없이 단독으로 실행할 수 있습니다. 분리한 원본을 직접 실행하려면 다음 명령을 사용합니다.

```powershell
python tools/lib/process_relations/process_relations.py --help
```

Python에서 분석을 시작할 때도 기능을 선택할 수 있습니다.

```python
raw = analyzer.analyze_dump(
    "inputs/kernel.lime", "inputs/isf.json.xz",
    pids=[7306], feature="network",
)
data = analyzer.build_data(raw)
```

`analyzer`는 앞의 조회 예시처럼 단일 배포 스크립트를 불러온 이름입니다. `feature`를 생략하면 전체 분석입니다. 기존 원본 모듈 `process_identity.analyze_dump`는 식별 전용의 별도 함수이므로, 기능 선택 API에는 전체 진입점이나 단일 배포 스크립트의 `analyze_dump`를 사용합니다.

기능 선택, 출력 범위, 원문 참조, 개별 실행과 내용 읽기 분리를 검사합니다.

```powershell
python -B -m unittest discover -s tests
```

## 해석 범위와 한계

- 파일 보유·소켓 연결·메모리 공유가 관측되었다고 해서 공격이나 과거 실행을 확정하지 않습니다. 실제 소켓 참조와 주소 대조에 따른 상대 후보도 구분합니다.
- 현재 FD 연결, 호출의 요청 버퍼, 실제 입출력 완료는 서로 다른 정보입니다. 수신 버퍼의 예전 값을 새로 받은 내용으로 해석하지 않습니다.
- 파일 캐시나 사용자 페이지가 수집에서 빠졌으면 주소를 알아도 내용을 읽을 수 없습니다. 누락·읽기 실패·지원하지 않는 구조·예산 초과를 결과에서 확인해야 합니다. 외부 파일로 누락 바이트를 채우지 않습니다.
- TCP 흐름에서 중간 누락과 서로 다른 겹침은 그대로 남깁니다. 이미 사라진 과거 통신이나 TLS 암호문의 평문 복원은 제공하지 않습니다.
- 순서대로 수집한 Core와 커널 덤프는 같은 순간의 상태가 아닙니다. 다른 런타임 분석 결과와의 제품 화면 통합은 별도 범위입니다.
- JSON에는 메모리에서 읽은 원문 바이트가 포함될 수 있습니다. 결과를 공유하기 전 인증 정보와 개인정보 포함 여부를 확인합니다.
