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

| 실제 검증한 커널 빌드 | 실행 환경과 확인 범위 |
|---|---|
| AL2023 `6.1.189-236.400.amzn2023.x86_64` | 공식 커널을 KVM에서 부팅. 수집·식별·옛 ORC 호출 복원·io_uring 파일 참조·프로토콜별 본문·COW·메모리 파일 복구 |
| AL2023 `6.12.113-138.209.amzn2023.x86_64` | 같은 시험과 새 ORC 형식·옛 io_uring 파일 표 |
| AL2023 `6.18.56-125.164.amzn2023.x86_64` | 같은 시험과 새 io_uring 자원 노드 |
| Ubuntu AWS `6.8.0-1067-aws` | 공식 커널을 KVM에서 부팅. 같은 수집·분석 시험과 프레임 연결을 이용한 호출 복원 |
| Ubuntu AWS `7.0.0-1014-aws` | 실제 Kubernetes Pod의 수집·분석. 41개 스레드, 별도 프로토콜 시험, TLS1.2/1.3 AES128/256 송신 레코드 인증 복원 |

KVM 시험은 커널을 별도로 부팅한 시험이며 전체 AMI나 그 안의 Kubernetes 배포 시험과 구분합니다. 네 커널의 별도 파일 목록을 가진 스레드에서 UDP와 메모리 파일을 수집·분석하고, 실제 원문·스레드 번호·프로세스 시작 시각과 대조했습니다. 동시 수집 중 바뀐 다른 프로세스 자료나 정책 밖 페이지는 부분 분석으로 남습니다. ARM64·5단계 페이지 표·검증하지 않은 호출 복원 방식은 지원 범위에 포함하지 않습니다.

확장 대상은 공개 사용 조사와 배포판의 현재 지원 정책을 함께 보고 골랐습니다. [OpenLogic 공개 조사](https://www.openlogic.com/system/files/2025-05/report-openlogic-2025-state-of-open-source-support.pdf)는 전체 응답 조직의 Linux 사용 조사이므로 AWS AMI 점유율로 해석하지 않습니다. [AWS AL2023 커널 지원 정책](https://docs.aws.amazon.com/linux/al2023/ug/kernel-update.html)과 [Ubuntu AWS 6.8 지원 패키지](https://ubuntu.com/security/notices/USN-8903-1)를 확인하고 Ubuntu·Amazon Linux의 유지보수 중인 계열을 우선했습니다.

KernelDump 범위 원장의 레코드 크기 상한은 수집기와 동일한 8MiB입니다. 분석기는 PFN 플래그 기록과 v9 추가 수집의 완료 근거도 검사합니다. 정확히 검토하지 않은 커널의 파일 모드 비트는 추정하지 않습니다. 이 경우 네트워크와 다른 파일 자료의 해석은 계속하고, 영향을 받는 파일 매핑 경로만 미확정으로 남깁니다. 7.0.0-42-generic의 비트는 해당 빌드의 헤더에서 확인했습니다.

### 시스템 콜 번호와 인자

Linux 공식 `syscall_64.tbl`의 native x86-64 전체 386개 번호·이름을 별도 `kernel_analyzer/relations/syscall_x86_64.json`에서 읽습니다. Linux 소스 기준과 SHA256도 이 파일에 있습니다. 분석할 때 인터넷에 접속하거나 외부 패키지를 설치하지 않습니다. 번호가 빠진 구간을 임의로 채우지 않으며, 번호표에 있다는 이유로 수집한 커널에서도 해당 기능이 켜져 있다고 판단하지 않습니다. x32·i386·ARM의 번호를 x86-64 이름으로 해석하지 않습니다.

저장된 번호와 실제 커널 호출 경로가 맞을 때 `syscall`, `syscall_name`, `syscall_raw_arguments`를 제공합니다. 마지막 값은 `di, si, dx, r10, r8, r9` 순서의 원래 값 6개입니다. 실제 인자 개수·이름·자료형·값·용도는 `syscall_details.arguments`에서 확인합니다. 별도 해석 옵션을 켤 필요는 없습니다. 기존 `syscall_arguments`의 이름과 조회 경로도 유지합니다.

Linux의 실제 인자 선언에서 `syscall_arguments_x86_64.json`을 생성했습니다. 번호표 386개 중 참조 소스에 구현이 있는 369개는 모든 고정 인자의 자료형을 갖습니다. 나머지 17개는 번호가 남아 있지만 참조 소스에 해당 구현이 없는 항목입니다. 정수의 16·32·64비트 크기와 음수 여부를 적용하며, 주소·길이·개수·FD·PID를 구분합니다.

예를 들어 `write(7, 0x400100, 5)`에서는 `7`을 열린 파일 번호로, `0x400100`을 보낼 내용의 주소로, `5`를 요청한 바이트 수로 읽습니다. FD 7은 해당 스레드의 파일 목록에서 실제 `file`을 찾고 inode·소켓·파이프 참조와 연결합니다. 버퍼는 해당 프로세스의 `mm`과 VMA에 연결하고 파일 매핑이면 파일 안의 위치도 계산합니다. 이 값만으로 5바이트 전송이 끝났다고 판단하지 않습니다.

| 인자 | 연결하거나 해석하는 자료 |
|---|---|
| FD·디렉터리 FD | 현재 파일 목록, file·inode·소켓·파이프. `sendfile`·`splice`의 두 FD도 각각 연결 |
| PID·pidfd | 호출자의 PID 공간에서 대상 task 확인. pidfd는 실제 파일 처리 함수와 pid 객체를 확인하고 대상 task에 연결 |
| 주소·길이 | 요청한 메모리 범위와 mm·VMA·파일 매핑 위치. 다른 프로세스의 주소는 그 프로세스의 mm에 연결 |
| 배열 안의 FD·주소 | iovec, pollfd, select 목록, msghdr, 송신 SCM_RIGHTS, AIO 요청, io_uring 파일 등록 |
| SysV IPC ID·키 ID | 호출자의 IPC 공간에 있는 실제 객체, key 객체와 자격 자료의 키 참조 |
| 명령에 따라 달라지는 인자 | fcntl·futex·BPF·prctl·ioctl 등에서 확인한 명령별 정의 적용 |

익명 `mmap`의 FD, 절대 경로의 일반 `openat` 디렉터리 FD 등 사용하지 않는 값은 구분합니다. 구조체 필드 위치는 입력 ISF에서 얻고, 공유 메모리 조회의 `shmid64_ds`처럼 실제 시스템 콜이 사용하는 형식도 따로 적용합니다. 사용자 메모리는 호출당 64KiB·전체 4MiB와 항목 수 제한 안에서 읽고 읽은 위치를 남깁니다. 환경변수 목록의 값은 읽지 않습니다.

**369개의 고정 인자 해석과 모든 내부 명령의 완전한 해석은 다릅니다.** 드라이버마다 다른 미등록 `ioctl`, 아직 정의하지 않은 명령, ISF에 없는 구조체와 일부 가변 길이 자료는 미해석 상태로 남깁니다. 인자 주소만 알고 크기를 모르면 길이를 만들지 않습니다. `selector.status`, `structure_status`, `errors`에서 이 범위를 확인합니다. 현재 FD 연결은 관측한 파일 목록의 값이며 호출 시작 때 커널이 확보한 파일과 같다고 보장하지 않습니다. 읽기 요청의 출력 버퍼에는 이전 내용이 남아 있을 수 있습니다.

번호가 알려져도 현재 호출 경로와 맞지 않으면 `saved_syscall_number`·`saved_syscall_name`만 남깁니다. 확인한 현재 호출은 `syscall`에만 있습니다. `stat` → `sys_newstat` 같은 이름 차이도 공식 처리 함수 이름으로 대조합니다. `resolve_call()`은 `raw_arguments_ref`, `syscall_details_ref`, `argument_resource_refs`로 원시 인자·해석·자원 연결을 가리킵니다.

번호를 조회하면 인자 정의도 함께 나옵니다. 아래 재생성 명령은 개발용이며 일반 분석에는 필요하지 않습니다. 파일 경로는 받은 Linux 소스와 새 출력 경로로 바꿉니다.

```powershell
python -m kernel_analyzer.relations.syscall_catalog --number 7
python -m kernel_analyzer.relations.syscall_catalog --generate-from inputs/syscall_64.tbl --source-ref LINUX_COMMIT_OR_TAG --output outputs/syscall_x86_64.json
python -m kernel_analyzer.relations.syscall_schema --linux-source inputs/linux --output outputs/syscall_arguments_x86_64.json
```

재생성은 새 JSON에 저장하며 기존 파일을 덮어쓰지 않습니다. 번호표와 인자 정의는 같은 Linux 소스로 맞추고 차이를 검토한 뒤 함께 갱신합니다. 두 JSON도 분석 소스 해시에 포함됩니다. 명령별 내부 자료의 해석을 늘리는 작업은 선언 목록 갱신과 별개입니다.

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

# 커널 포인터 기반 비런타임 프로세스 내부 확인 (선택 PodDump Core 연결)
python -m kernel_analyzer peek --case inputs/capture -s inputs/isf.json --pid 7306 --core-dir inputs/poddump -o outputs/peek_001

# 코드 변경·memfd·격리·비런타임 프로세스 내부 확인 통합 실행
python -m kernel_analyzer forensics --case inputs/capture -s inputs/isf.json --pid 7306 --core-dir inputs/poddump -o outputs/forensics_001
```

`relations`는 수집 폴더 대신 LiME 파일을 `--file` 또는 `-f`로 직접 받을 수 있습니다. 이때도 필요한 ISF와 `--pid` 또는 PodDump 기록을 지정합니다. `network`에서 PID를 생략하면 도달 가능한 프로세스의 소켓을 조사합니다. `files`는 항상 전역 목록을 만들며 `--pid`를 받지 않습니다. 프로세스별 파일 관계는 `relations --feature files`로 확인합니다.

네트워크의 기본 복구는 커널 구조에서 실제 참조한 소켓·큐를 따라갑니다. 물리 메모리 전체에서 TLS 형식 후보도 찾으려면 `--carve-tls`를 추가합니다. 이때도 형식 후보와 인증된 평문, 현재 소켓 보유 관계는 구분합니다. 탐색량은 `--max-carve-bytes`로 제한합니다.

별도 네트워크 분석은 프로세스 leader와 그 스레드의 FD 표를 확인합니다. IPv4/IPv6 TCP/UDP에 더해 AF_UNIX 소켓 이름, 상대 커널 포인터와 큐 상태도 기록합니다. 한 sk_buff의 일부가 수집되지 않았으면 읽힌 구간마다 원래 위치를 붙여 보존합니다. TCP 순서 번호를 확인할 수 있으면 각 수신 구간도 별도로 내보냅니다. 중간의 빈 구간을 채우거나 전체 통신으로 표시하지 않습니다. 큐의 순방향 포인터가 가리킨 sk_buff의 역방향 연결이 맞지 않으면 바이트 후보를 별도 보존하지만 해당 소켓의 내용으로 귀속하지 않습니다. 결과의 스레드별 FD 표 수와 부분 버퍼 상태를 확인하세요.

## 심층 검사 범위와 부분 입력

코드 비교와 익명 실행 메모리 검사의 기본 한도는 각각 16,384쪽입니다. `--max-pages-per-vma`, `--max-compared-pages`, `--max-anon-exec-pages`로 조절할 수 있습니다. 프로세스 내부 검사는 기본 4,096개 스레드, 명령행 64KiB, 환경변수 128KiB를 허용합니다. `--max-threads`, `--max-argv-bytes`, `--max-env-bytes`, `--max-stack-words`, `--max-syscall-peek-bytes`로 바꿀 수 있습니다. 적용한 값은 결과의 `analysis_limits`에 남습니다. 한도 때문에 빠진 자료가 있으면 완료로 표시하지 않습니다.

PodDump가 저장 완료 시각과 읽힌 구간을 남긴 부분 Core도 사용할 수 있습니다. 새 PodDump가 남긴 `core_sha256`이 있으면 이를 확인한 뒤 읽습니다. Core와 커널 덤프는 별도 시각의 자료입니다. PID·프로세스 시작 시각이 맞아도 그 사이에 실행 파일을 바꾸지 않았다는 사실까지 증명되지는 않습니다. 비교 결과에는 자료의 출처와 수집 시점 관계를 함께 남깁니다.

프로세스 내부 값은 커널 덤프와 Core의 조각을 이어 붙여 만들지 않습니다. 한 수집본의 연속 구간을 사용하며, 다른 수집본의 확보 범위는 `observations`로 구분합니다. 코드 비교·실행 상태·파일 복구는 스레드별 실제 주소 공간을 확인하고 같은 공간은 한 번만 분석합니다. 대표 프로세스의 Core를 다른 스레드 주소 공간에 대입하지 않습니다. 코드와 peek의 `address_spaces`, `thread_owners`에서 각 결과의 소유자를 확인할 수 있습니다.

이전 `kernel_analyzer.web_checks.code/isolation/memfd` 명령은 같은 이름으로 실행할 수 있지만, 이제 `forensics`와 같은 구현·JSON을 사용합니다. Python 코드에서 예전 검사 클래스를 직접 가져왔다면 `kernel_analyzer.forensics`의 해당 API로 바꿔야 합니다. 별도 분석 규칙 두 벌을 유지하지 않습니다.

파일 복구는 대표 프로세스와 스레드의 서로 다른 메모리 공간을 확인하고, 같은 공간은 묶어서 소유 스레드를 기록합니다. 웹 memfd 검사는 함수 이름표가 없을 때 ELF가 알려 주는 실행 구간을 표시하며 함수 경계는 미확인으로 남깁니다. 명령어 해석기가 없으면 원문 바이트만 보여 줍니다.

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

매핑 내용 검사는 기본 파일당 읽기 시도량 256MiB, 전체 검사량 2GiB로 제한합니다. `--max-mapped-file-bytes`, `--max-mapped-bytes`로 바꿀 수 있습니다. 관측 파일 크기가 256MiB를 넘어도 예산 내에 있는 매핑 페이지는 부분 복구합니다. 한도에 걸린 파일과 구간은 부분 분석으로 남으며 파일 목록에서 지우지 않습니다. 이 한도는 파일 캐시 전체 탐색 한도와 구분합니다.

`process-maps`, `process-fds`, `link-processes`, `verify` 보조 명령도 제공합니다. 각 명령의 `--help`에서 입력 형식을 확인할 수 있습니다.

`process-fds`는 주 스레드와 관측한 다른 스레드의 파일 목록을 함께 읽습니다. 같은 파일 목록과 경로 기준을 공유하면 한 번만 해석하고 `tids`로 소유 스레드를 남깁니다. 서로 다른 파일 목록에서 같은 FD 번호가 보이더라도 하나로 합치지 않습니다. JSON의 `thread_tables`, `files_address`, `path_context_tid`에서 구분할 수 있습니다. `--max-fds`는 전체 조회의 슬롯 예산이며 `--max-threads`도 조절할 수 있습니다. 파일 관계를 확인하는 `link-processes`의 FD 참조에는 선택적인 `tid`와 그 스레드의 `task_address`를 함께 지정할 수 있습니다.

저장 전 목록의 조각이나 선택 저장한 파일을 원본 덤프와 대조할 수 있습니다.

```powershell
python -m kernel_analyzer.recovery verify --case inputs/capture --result outputs/run_001/files
python -m kernel_analyzer.recovery verify --case inputs/capture --result outputs/selected_files
```

검사는 실제 바이트와 기록된 출처를 대조합니다. 확인할 조각이 없으면 `nothing_to_verify`로 남기며 통과로 처리하지 않습니다. 내용이 일치하더라도 미검증 소유 관계나 빠진 구간까지 확인된 것은 아닙니다.

## 네트워크 결과 조회

```powershell
python -m kernel_analyzer.network --show outputs/run_001/network
python -m kernel_analyzer.network --show outputs/run_001/network --socket-limit 4 --limit 3 --body-lines 4
python -m kernel_analyzer.network --show outputs/run_001/network --detail decrypted-1 --strings
```

CLI는 수집본 식별 정보, 분석 상태, 현재 IP와 UNIX 소켓 일부, 결과별 소유 관계와 본문 미리보기를 순서대로 표시합니다. 소켓은 기본적으로 각 종류에서 6개씩 표시하며 --socket-limit 0으로 전체를 볼 수 있습니다. --color auto가 기본이며 --color always 또는 --color never로 바꿀 수 있습니다. 저장되는 output.txt에는 색상 제어 문자를 넣지 않습니다. --evidence를 지정하면 전체 덤프 해시, 항목 SHA256과 출처 상세를 표시합니다. --strings는 검증된 텍스트만 출력합니다.

평문 후보, TLS 형식 후보, 인증 복호화 성공을 구분합니다. 커널이 암호화를 맡는 kTLS의 실제 문맥과 키·순서 상태가 남아 있고 AES-GCM 인증 검사를 통과한 TLS 1.2·1.3 소프트웨어 송신 레코드를 원문으로 제공합니다. AES-128·256을 지원합니다. TLS 1.3은 현재 키를 설정한 뒤의 순서 범위를 역순으로 확인하며, 여러 키에 기회를 번갈아 주고 전체 인증 시도 예산을 지킵니다. 인증한 원문 안의 내용 종류와 끝의 채움 바이트도 분리합니다. 수신 키·장치 오프로딩·임의 사용자 공간 TLS 키 탐색은 지원하지 않습니다. 키 원문을 보고서에 별도 필드로 기록하지 않습니다.

관계 분석에서 파일 캐시의 관측 바이트가 모두 있어도 페이지가 PG_uptodate 상태로 확인되지 않으면 완전한 파일 본문으로 표시하지 않습니다. peek의 저장된 시스템 콜 번호는 호출 경로 검증과 다르므로 별도 미검증 상태로 표시합니다. PodDump 기록으로 peek 또는 forensics 대상을 지정하면 같은 덤프의 프로세스 식별값을 대조한 대상만 심층 검사합니다. 보조 Core는 PodDump schema 2의 완료된 프로세스 행과 수집 범위 완료가 확인된 경우에만 후보로 선택합니다. Core의 PT_LOAD 주소와 파일 오프셋도 manifest의 수집 구간과 대조합니다.

TCP 순서 공백이나 충돌을 숨겨 전체 통신처럼 연결하지 않습니다. HTTP/1 해석은 확인한 바이트와 지원한 길이 규칙 안에서 수행합니다. 덤프에 남은 DNS 질문과 일부 응답 레코드, HTTP/2 프레임 헤더 및 평문 DATA 미리보기도 제한된 범위에서 기록합니다. DNS 레코드가 끊기면 부분 상태로 표시하며 HTTP/2의 HPACK 헤더와 gRPC 메시지는 아직 해석하지 않습니다. 응용 프로토콜 해석은 확인된 바이트의 형식 판단이며 전체 거래의 복원을 뜻하지 않습니다. 복구 결과에는 메모리의 원문 바이트가 들어가므로 공유할 때 실제 내용을 확인해야 합니다.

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
| `kernel_analyzer/forensics/` | 코드 변경·익명 실행, memfd 공유, 격리·자격 상태, 커널 포인터 기반 프로세스 내부 확인 |
| `web/` | 로컬 분석 웹 서버·화면·실행 설정 예제 |
| `kernel_analyzer/cli.py` | 공통 실행 인자, 기능 실행과 통합 결과 |
| `kernel_analyzer/links.py` | 같은 덤프의 inode·소켓 주소에 근거한 결과 연결 |

네트워크와 파일 복구는 같은 수집본 검증기·ISF 객체 해석기·FD 탐색기를 사용합니다. 관계 분석은 검증된 기존 읽기 방식을 유지하며 필요한 필드만 준비하는 별도 읽기 계층을 사용합니다. 서로 다른 초기화 조건을 추정값으로 맞추지 않습니다.

저장소 최상위 구성은 다음과 같습니다.

```text
kernel_analyzer/
web/
README.md
.gitignore
```

분석 명령은 `python -m kernel_analyzer`를 기준으로 합니다. 분석 코드와 기능별 진입점은 같은 패키지 안에 있으며 웹 서버는 `web/`에 있습니다. 덤프·ISF·분석 결과와 개발용 검사 코드는 배포 저장소에 포함하지 않습니다. 커널 구조와 지원 조건이 다른 입력은 별도로 검증해야 하며, 소켓·파일·메모리 관계만으로 실제 통신 완료나 공격을 확정하지 않습니다.

## 웹에서 결과 보기

[로컬 웹 실행 방법](web/README.md)에 따라 `web/config.example.json`을 `web/config.local.json`으로 복사하고 고정 ISF와 커널 버전을 설정합니다. `python -m pip install -r web/requirements_code.txt`로 코드 해석기를 설치한 뒤 `.\web\start_web.ps1`을 실행하고 `http://127.0.0.1:8765`를 엽니다. 웹에서 수집 폴더를 지정하거나 덤프·manifest·범위 기록을 선택해 분석할 수 있습니다. 기존 결과, 파일 본문, 커널 호출, 의심 프로세스의 변경 코드와 memfd 실행 근거도 확인할 수 있습니다. 실제 덤프·ISF·로컬 설정은 포함하지 않습니다.
