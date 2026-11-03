# kernel-analyzer

Linux 커널 메모리 덤프에서 프로세스의 자원 관계, 네트워크에 남은 바이트, 복구 가능한 파일을 분석합니다. 코드는 `kernel_analyzer` 안에서 기능별 모듈로 나눕니다.

프로세스가 실제로 가리키는 파일·소켓·메모리와, 커널의 파일 목록·페이지 캐시에서 찾은 자료를 구분합니다. 결과 사이의 연결은 같은 덤프의 해시와 커널 객체 주소를 대조합니다. 파일 이름이나 PID가 같다는 이유로 연결하지 않습니다.

## 실행 환경과 입력

Python 3.12 이상과 표준 라이브러리를 사용합니다. 외부 패키지나 Volatility 설치는 필요하지 않습니다. 저장소 전체를 함께 사용합니다.

- `--case`: KernelDump schema 2 수집 폴더입니다. `manifest.json`, `ranges.jsonl`, 수집된 LiME 파일이 필요합니다. 해시·LiME 헤더·수집 범위 원장을 검사합니다.
- `--symbols` 또는 `-s`: 수집한 커널에 맞는 ISF입니다. ISF에는 커널 자료의 이름·크기·저장 위치가 들어 있습니다. JSON·GZIP·XZ 입력을 지원합니다.
- `--pid`: 노드에서 프로세스를 구분하는 PID입니다. 컨테이너 내부 PID와 구분합니다.
- `--manifest` 또는 `-m`: 선택 프로세스와 실행 식별 정보를 확인할 PodDump schema 2 기록입니다.
- `--output` 또는 `-o`: 아직 존재하지 않는 새 결과 폴더입니다. 입력 폴더 밖에 지정합니다.

분석 대상은 Linux x86-64입니다. 네트워크 증거와 전역 파일 복구의 공통 해석기는 4단계 페이지 표와 4KiB·2MiB·1GiB 매핑을 지원하며, 수집 기록의 커널 심볼 주소·배너·직접 매핑 기준을 대조합니다. 필요한 구조나 수집 페이지가 없으면 실패 또는 부분 분석으로 기록합니다. 모든 커널 빌드의 지원을 보장하지 않습니다.

## 기본 사용법

아래 명령은 저장소 최상위 폴더에서 실행합니다. `inputs` 경로와 PID는 자신의 입력으로 바꿉니다.

프로세스 관계, 네트워크 증거, 파일 목록을 함께 분석합니다.

```powershell
python -m kernel_analyzer all --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/run_001
```

`all`에서 PID는 프로세스 관계와 네트워크 분석 대상을 정합니다. **파일 복구 목록은 노드 전체의 커널 목록과 메모리 매핑을 탐색합니다.** 파일 본문은 이 단계에서 자동 저장하지 않습니다. 선택 프로세스와 파일 복구 결과의 연결은 별도 `links.json`에 남깁니다.

필요한 작업만 실행할 수도 있습니다.

```powershell
# 선택 프로세스의 파일·소켓·호출·메모리 관계
python -m kernel_analyzer relations --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/relations_001

# 소켓 큐, 통신 바이트와 조건부 TLS 인증 복호화
python -m kernel_analyzer network --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/network_001

# 전역 파일 목록과 복구 가능 구간 확인
python -m kernel_analyzer files --case inputs/capture -s inputs/isf.json -o outputs/files_001
```

`relations`는 수집 폴더 대신 LiME 파일을 `--file` 또는 `-f`로 직접 받을 수 있습니다. 이때도 필요한 ISF와 `--pid` 또는 PodDump 기록을 지정합니다. `network`에서 PID를 생략하면 도달 가능한 프로세스의 소켓을 조사합니다. `files`는 항상 전역 목록을 만들며 `--pid`를 받지 않습니다. 프로세스별 파일 관계는 `relations --feature files`로 확인합니다.

네트워크의 기본 복구는 커널 구조에서 실제 참조한 소켓·큐를 따라갑니다. 물리 메모리 전체에서 TLS 형식 후보도 찾으려면 `--carve-tls`를 추가합니다. 이때도 형식 후보와 인증된 평문, 현재 소켓 보유 관계는 구분합니다. 탐색량은 `--max-carve-bytes`로 제한합니다.

## 프로세스 관계의 기능별 실행

프로세스 관계 내부의 기능도 따로 실행할 수 있습니다.

```powershell
python -m kernel_analyzer relations --feature network --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/socket_relations
```

| `--feature` | 제공하는 정보 |
|---|---|
| `identity` | 이름, 노드·컨테이너 PID, 부모·자식, cgroup·Pod·컨테이너 소속 |
| `network` | 열린 소켓, 주소·상태, 상대와 NAT 후보, 소켓 내용 |
| `files` | 열린 파일·파이프, 보유자, 파일 매핑과 관련 내용 |
| `memory` | 주소 공간, 메모리 구간, 보유자와 선택 물리 공유 |
| `activity` | 스레드의 현재 커널 호출·인자·요청 버퍼와 참조 자원 |
| `pending` | UNIX 전달 대기 파일과 io_uring 등록 파일 |
| `execution` | 실행 파일·실행 매핑과 현재 ptrace 관계 |
| `all` | 위 기능 전체. 기본값 |

기능 모듈 자체도 실행할 수 있습니다. 이 방식의 `-o`는 JSON **파일 경로**입니다.

```powershell
python -m kernel_analyzer.relations.process_network -s inputs/isf.json -f inputs/capture/memory.lime --pid 7306 -o outputs/network.json --tree
python -m kernel_analyzer.relations.process_files -s inputs/isf.json -f inputs/capture/memory.lime --pid 7306 -o outputs/files.json
python -m kernel_analyzer.relations.process_relations --help
```

개별 기능은 필요한 공통 읽기 작업만 함께 수행합니다. 파일 소유 목록이나 메모리 구간을 읽었다는 이유로 모든 심층 분석을 실행하지 않습니다. 전체·개별 관계 JSON은 schema7을 유지하며, 개별 결과에는 `analysis_feature`를 기록합니다. `--no-contents`로 내용 읽기를 끌 수 있습니다.

## 복구 파일의 선택 저장

파일 목록을 열고, 필요한 항목의 ID를 확인합니다. 통합 실행에서는 `files` 하위 폴더를 지정합니다.

```powershell
python -m kernel_analyzer.recovery --browse outputs/run_001/files --no-interactive
```

확인한 ID만 새 폴더에 저장합니다.

```powershell
python -m kernel_analyzer.recovery --browse outputs/run_001/files --select 1 2 --save-to outputs/selected_files
```

저장 전에 원본 덤프와 실제 바이트 출처를 대조합니다. 파일 캐시, 프로세스 매핑의 내용, 소유·파일 위치가 미확정인 조각을 구분합니다. 같은 inode에 연결되었다고 해서 미확정 내용이 검증된 파일 본문으로 바뀌지는 않습니다. 빠진 구간을 0이나 외부 디스크 파일로 채우지 않습니다.

매핑 내용 검사는 기본 파일당 256MiB, 전체 검사량 2GiB로 제한합니다. `--max-mapped-file-bytes`, `--max-mapped-bytes`로 바꿀 수 있습니다. 한도에 걸린 파일과 구간은 부분 분석으로 남으며 파일 목록에서 지우지 않습니다. 이 한도는 파일 캐시 전체 탐색 한도와 구분합니다.

`process-maps`, `process-fds`, `link-processes`, `verify` 보조 명령도 제공합니다. 각 명령의 `--help`에서 입력 형식을 확인할 수 있습니다.

저장 전 목록의 조각이나 선택 저장한 파일을 원본 덤프와 대조할 수 있습니다.

```powershell
python -m kernel_analyzer.recovery verify --case inputs/capture --result outputs/run_001/files
python -m kernel_analyzer.recovery verify --case inputs/capture --result outputs/selected_files
```

검사는 실제 바이트와 기록된 출처를 대조합니다. 확인할 조각이 없으면 `nothing_to_verify`로 남기며 통과로 처리하지 않습니다. 내용이 일치하더라도 미검증 소유 관계나 빠진 구간까지 확인된 것은 아닙니다.

## 네트워크 결과 조회

```powershell
python -m kernel_analyzer.network --show outputs/run_001/network
python -m kernel_analyzer.network --show outputs/run_001/network --detail decrypted-1 --strings
```

평문 후보, TLS 형식 후보, 인증 복호화 성공을 구분합니다. kTLS의 실제 문맥과 키·순서 상태가 남아 있고 AES-GCM 태그 검증에 성공한 TLS 1.2 소프트웨어 송신 레코드만 인증된 평문으로 제공합니다. TLS 1.3·수신 키·장치 오프로딩·임의 사용자 공간 TLS 키 탐색은 지원하지 않습니다. 키 원문을 보고서에 별도 필드로 기록하지 않습니다.

TCP 순서 공백이나 충돌을 숨겨 전체 통신처럼 연결하지 않습니다. HTTP 해석도 확인한 바이트와 지원한 길이 규칙 안에서 수행합니다. 복구 결과에는 메모리의 원문 바이트가 들어가므로 공유할 때 실제 내용을 확인해야 합니다.

## 결과 형식

공통 진입점은 `result.json`을 만듭니다.

| 항목 | 의미 |
|---|---|
| `schema_version` | 통합 결과 규격 버전. 현재 1 |
| `capture` | 입력 경로·해시·수집 정보 |
| `status` | `complete`, `partial`, `failed` |
| `modules` | 실행한 기능의 상태·범위·상세 결과와 로그 경로 |
| `links` | 같은 덤프의 실제 자원 연결을 저장한 파일. 생성한 경우에만 존재 |
| `errors` | 기능 사이의 연결 등 통합 단계 오류 |
| `source_sha256` | 사용한 모든 분석 모듈의 소스 해시 |

종료값은 완료 `0`, 부분 분석 `2`, 실행 실패 `1`입니다. 명령 인자 오류도 `2`일 수 있습니다. 일부 기능이 실패해도 다른 기능이 확보한 결과는 남습니다. 빈 결과와 미수집·읽기 실패·미지원은 같은 뜻이 아닙니다.

분석 뒤에는 덤프 해시를 다시 확인하고 `capture.post_analysis_hash_verified`에 결과를 남깁니다. 입력이 바뀌거나 끝까지 확인할 수 없으면 통합 상태를 `failed`로 기록합니다. 각 기능의 예외와 읽기 실패는 해당 로그나 상세 결과에서 확인할 수 있습니다.

상세 자료는 `relations.json`, `network/evidence.json`, `files/report.json`과 `files/files.jsonl`에 있습니다. 각 기능의 원문 규격과 주소·바이트 출처를 유지합니다. `links.json`의 참조는 이 상세 자료의 위치를 가리키며 본문을 다시 복사하지 않습니다.

## 코드 구성

| 폴더·모듈 | 역할 |
|---|---|
| `kernel_analyzer/common/` | 수집본 검증, 공통 ISF·커널 객체 해석, FD·VMA 기록, 파일 식별, 소스 해시 |
| `kernel_analyzer/relations/` | 프로세스 관계의 7개 기능과 분석 순서·JSON 조회 |
| `kernel_analyzer/network/` | 소켓 큐, 텍스트 해석, TLS 인증, 응용 데이터와 출력 |
| `kernel_analyzer/recovery/` | 매핑·파일 캐시 복구, 목록·선택 저장, 프로세스 연결과 검증 |
| `kernel_analyzer/cli.py` | 공통 실행 인자, 기능 실행과 통합 결과 |
| `kernel_analyzer/links.py` | 같은 덤프의 inode·소켓 주소에 근거한 결과 연결 |

네트워크와 파일 복구는 같은 수집본 검증기·ISF 객체 해석기·FD 탐색기를 사용합니다. 관계 분석은 검증된 기존 읽기 방식을 유지하며 필요한 필드만 준비하는 별도 읽기 계층을 사용합니다. 서로 다른 초기화 조건을 추정값으로 맞추지 않습니다.

저장소 최상위 구성은 다음과 같습니다.

```text
kernel_analyzer/
README.md
.gitignore
```

실행은 `python -m kernel_analyzer`를 기준으로 합니다. 코드와 기능별 진입점은 모두 같은 패키지 안에 있습니다. 덤프·ISF·분석 결과와 개발용 검사 코드는 배포 저장소에 포함하지 않습니다. 커널 구조와 지원 조건이 다른 입력은 별도로 검증해야 하며, 소켓·파일·메모리 관계만으로 실제 통신 완료나 공격을 확정하지 않습니다.
