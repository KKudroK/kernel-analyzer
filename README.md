# kernel-analyzer

Linux 커널 메모리 덤프에서 프로세스의 자원 관계, 네트워크에 남은 바이트, 복구 가능한 파일, 터미널 화면, 커널 링버퍼 로그(`printk`), 그리고 닫히거나 소비된 직후의 커널 잔류 증거를 분석합니다. 또한 CPython·Native(C/C++/Rust)·Go 등 사용자 공간 런타임 분석기가 커널 증거를 즉시 조회할 수 있도록 전용 런타임 연계 브리지(`kernel_analyzer.runtime_bridge`)를 제공합니다.

프로세스가 실제로 가리키는 파일·소켓·메모리와, 커널의 파일 목록·페이지 캐시·해시 테이블에서 찾은 자료를 구분합니다. 결과 사이의 연결은 같은 덤프의 해시와 커널 객체 주소를 대조합니다. 파일 이름이나 PID가 같다는 이유로 연결하지 않습니다.

## 실행 환경과 입력

Python 3.12 이상과 표준 라이브러리를 사용합니다. 외부 패키지나 Volatility 설치는 필요하지 않습니다. 저장소 전체를 함께 사용합니다.

- `--case`: KernelDump schema 2 수집 폴더입니다. `manifest.json`, `ranges.jsonl`, 수집된 LiME 파일이 필요합니다. 해시·LiME 헤더·수집 범위 원장을 검사합니다.
- `--symbols` 또는 `-s`: 수집한 커널에 맞는 ISF(Intermediate Symbol Format, 커널 구조체와 심볼 위치 정보 파일)입니다. JSON·GZIP·XZ 입력을 지원합니다.
- `--pid`: 노드에서 프로세스를 구분하는 호스트 PID입니다. 컨테이너 내부 PID(`namespace_pid`)와 구분합니다.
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

프로세스 관계, 네트워크 증거, 파일 목록, 터미널, 커널 로그(`printk`), 런타임 연계 번들(`runtime_bridge.json`)을 함께 분석합니다.

```powershell
python -m kernel_analyzer all --case inputs/capture -s inputs/isf.json --pid 28604 28616 -o outputs/run_001
```

필요한 모듈만 단독으로 실행할 수도 있습니다.

```powershell
# 선택 프로세스의 파일·소켓·호출·메모리·I/O 통계·dcache·네트워크 토폴로지 관계 및 runtime_bridge.json 생성
python -m kernel_analyzer relations --case inputs/capture -s inputs/isf.json --pid 28604 28616 -o outputs/relations_001

# 소켓 큐, 통신 바이트와 조건부 TLS 인증 복호화
python -m kernel_analyzer network --case inputs/capture -s inputs/isf.json --pid 28604 -o outputs/network_001

# 전역 파일 목록과 복구 가능 구간 확인
python -m kernel_analyzer files --case inputs/capture -s inputs/isf.json -o outputs/files_001

# PTY 입출력 버퍼·호스트 콘솔·파이프 조각 복구
python -m kernel_analyzer terminal --case inputs/capture -s inputs/isf.json --pid 28604 -o outputs/terminal_001

# 커널 블랙박스 링버퍼(dmesg / printk_ringbuffer) 복원 및 보안 알림 분류
python -m kernel_analyzer printk --case inputs/capture -s inputs/isf.json -o outputs/printk_001

# 커널 포인터 기반 비런타임 프로세스 내부 확인 (선택 PodDump Core 연결)
python -m kernel_analyzer peek --case inputs/capture -s inputs/isf.json --pid 28604 --core-dir inputs/poddump -o outputs/peek_001

# 코드 변경·memfd·격리·비런타임 프로세스 내부 확인 통합 실행
python -m kernel_analyzer forensics --case inputs/capture -s inputs/isf.json --pid 28604 --core-dir inputs/poddump -o outputs/forensics_001
```

`relations`, `terminal`, `printk`, `peek`, `forensics`는 수집 폴더 대신 LiME 파일을 `--file` 또는 `-f`로 직접 받을 수 있습니다.

## 심층 커널 포렌식 확장 기능

단순히 현재 열려 있는 파일 디스크립터(FD) 목록만 나열하는 것을 넘어, 프로세스가 이미 읽고 소비했거나 닫아버린 직후에도 커널 메모리에 남아 있는 증거를 구조체 역추적으로 복원합니다.

1. **파이프·소켓 소비 후 잔류 데이터(Consumed Residual) 및 `AF_UNIX` 큐·상대 신원 복원**
   - `pipe_inode_info`에서 아직 읽히지 않은 구간(`[tail, head)`)이 0바이트여도, 소비 직후 해제되지 않고 남아 있는 링 슬롯(`pipe_buffer.offset > 0`)과 `tmp_page`에서 방금 전달된 파이프 평문(`storage="pipe_consumed_residual"`)을 복원합니다.
   - `AF_UNIX` 도메인 소켓의 수신 큐(`sk_receive_queue`)·송신 큐(`sk_write_queue`) 평문과 함께 `sk_peer_pid`(상대 호스트·네임스페이스 PID) 및 `sk_peer_cred`(UID·GID·EUID·EGID)를 복원합니다.
2. **전역 `tcp_hashinfo.ehash` 순회 및 `TCP_TIME_WAIT` 종료 연결 복원**
   - 프로세스가 소켓을 닫아 FD 테이블에서 사라진 뒤에도 커널 전역 TCP 해시 테이블(`tcp_hashinfo.ehash`)에 약 60초 동안 남아 있는 `inet_timewait_sock`(`TCP_TIME_WAIT`)과 활성 소켓을 `skc_nulls_node` 역참조 검증과 함께 복원합니다.
3. **프로세스 누적 I/O 통계(`ioac`), 감사 `loginuid`, FD별 권한 위임(`file.f_cred`) 계보**
   - 사용자 공간 메모리(Core)가 없거나 현재 열린 소켓·파일이 없더라도 `task_struct.ioac`의 누적 읽기·쓰기 바이트(`rchar`, `wchar`, `read_bytes`, `write_bytes`)와 시스템 콜 횟수(`syscr`, `syscw`)로 과거 대량 데이터 처리 여부를 확인합니다.
   - `task_struct.cred`(현재 프로세스 권한, 예: `euid=1000`)와 각 열린 파일의 `file.f_cred`(파일을 열 당시의 권한, 예: `euid=0`)를 대조하여 루트 프로세스로부터 상속받아 유지 중인 특권 FD(`privilege_mismatch_fds`)를 자동으로 식별합니다.
4. **마운트 네임스페이스 하향 VFS Dentry Cache(`dcache`) 탐색 및 삭제·닫힌 파일 복원**
   - 각 프로세스의 `mnt_namespace.root`에서 시작해 자식 디렉터리 엔트리(`dentry`) 트리를 하향 탐색하여, 현재 어떤 프로세스도 FD로 열고 있지 않은 **닫힌 일반 파일(`closed_regular_files`)**, **삭제된 파일(`unlinked_dentries`, `i_nlink == 0`)**, <b>조회 실패 흔적(<code>negative_dentries</code>, <code>d_inode == 0</code>)</b>을 찾아내고 페이지 캐시(`i_mapping`)에 상주하는 파일 본문 미리보기를 함께 복원합니다.
5. **네트워크 네임스페이스 인터페이스 토폴로지·무차별 모드(`IFF_PROMISC`) 및 ARP 캐시(`arp_tbl`)**
   - 컨테이너·파드별 `net` 네임스페이스의 `net_device` 목록, IPv4 주소(`in_ifaddr`), MAC 주소, 누적 패킷·바이트 통계(`stats`), 패킷 스니핑 징후인 무차별 모드(`IFF_PROMISC` 및 `promiscuity > 0`)를 확인합니다.
   - 전역 `arp_tbl` 이웃 해시 테이블을 순회하여 파드·노드 IP와 MAC 주소, 연결된 호스트 `veth`/`cali*` 인터페이스 매핑을 복원합니다.
6. **`inotify`/`fanotify` 감시 경로 역추적 및 `timerfd` 주기·만료 시각 복원**
   - `inotify`·`fanotify` FD의 `fsnotify_group` → `fsnotify_mark` → `fsnotify_mark_connector` → `inode.i_dentry` → `d_parent` 체인을 역추적하여 프로세스가 실시간 감시 중인 대상 파일·디렉터리의 전체 경로(`watched_path`)와 이벤트 마스크를 복원합니다.
   - `timerfd` FD의 `timerfd_ctx` 및 `hrtimer`에서 타이머 클록(`CLOCK_MONOTONIC`, `CLOCK_REALTIME` 등), 반복 주기(`interval_ns`), 다음 만료 시각(`softexpires_ns`)을 복원합니다.
7. **커널 블랙박스 링버퍼(`printk` / `dmesg`) 복원**
   - 잠금 없는 `printk_ringbuffer`(`prb`)와 구형 `log_buf`를 모두 지원하며, OOM 강제 종료(`oom_kill`), 세그폴트·트랩(`crash_or_fault`), 커널 패닉·Oops(`kernel_oops_or_bug`), 모듈·eBPF 적재(`module_or_trace`), 감사·보안 이벤트(`security_or_audit`), 컨테이너·네트워크 이벤트(`container_or_k8s`)를 자동 분류합니다.

## 런타임 분석기 연계 브리지 (`kernel_analyzer.runtime_bridge`)

CPython, Native(C/C++/Rust), Go 등 사용자 공간(Core 덤프) 분석기가 커널 분석 결과를 복잡하게 재파싱하지 않고 즉시 연계할 수 있도록 `KernelRuntimeBridge` 파이썬 API와 `runtime_bridge.json` 출력을 제공합니다.

```powershell
# 기존 분석 폴더 또는 relations.json에서 런타임 연계 번들 생성
python -m kernel_analyzer.runtime_bridge -i outputs/relations_001 -o outputs/runtime_bridge.json --pid 28604 28616
```

Python 코드에서 직접 호출할 때는 다음과 같이 사용합니다.

```python
from kernel_analyzer import KernelRuntimeBridge

bridge = KernelRuntimeBridge.from_output_dir("outputs/relations_001")

# 1. Core 덤프/PodDump의 컨테이너 내부 PID, 이름, 파드 UID, 부팅 기준 시작 시각으로 호스트 PID 매칭
candidates = bridge.match_process(namespace_pid=1, process_name="billing-api")
host_pid = candidates[0]["host_pid"]

# 2. 런타임 객체(예: Python socket/FileIO, C/Rust/Go struct)에서 발견한 정수 FD 번호를 커널 객체·평문·권한 계보로 즉시 해석
fd_info = bridge.resolve_fd(host_pid, fd=3)

# 3. Core 덤프의 가상 주소(함수 포인터, 힙/스택 버퍼, mmap 영역)를 커널 VMA·원본 파일·파일 내 오프셋으로 변환
va_info = bridge.resolve_virtual_address(host_pid, "0x400000")

# 4. 컨테이너 내부 TID 또는 호스트 TID로 커널 스택 프레임·검증된 시스템 콜·진행 중인 I/O 버퍼 조회
thread_info = bridge.resolve_thread(host_pid, namespace_tid=1)

# 5. 대상 프로세스의 전체 통합 문맥(ID, 누적 I/O·권한, FD 맵, 스레드, 메모리 맵, 닫힌 dcache 파일, TIME_WAIT 소켓, 터미널) 조회
ctx = bridge.get_process_context(host_pid)
```

## 다중 커널 버전 지원 (Linux 4.18 ~ 7.x)

특정 커널 버전의 오프셋을 하드코딩하지 않고, 입력된 ISF에서 구조체 필드와 열거형(`enum`) 상수를 읽어 커널 버전에 맞는 탐색 알고리즘을 자동으로 선택합니다. Rocky Linux 8(4.18)부터 Ubuntu/Mainline 7.0·7.3까지 55개 실제 커널 ISF에서 레이아웃 컴파일과 버전 분기를 검증했습니다.

| 커널 영역 | 구형·중기 커널 구조 | 최신 커널 구조 | 분석기 처리 방식 |
|---|---|---|---|
| VFS `dentry` 자식 리스트 | `< 6.8`: `d_subdirs` / `d_child` (`list_head` 원형 리스트) | `>= 6.8`: `d_children` / `d_sib` (`hlist_head` / `hlist_node`) | ISF 필드 존재 여부로 `hlist`와 원형 `list_head` 탐색 자동 전환 |
| 프로세스 VMA 탐색 | `< 6.1`: `mm_struct.mmap` (`vm_next` 연결 리스트) | `>= 6.1`: `mm_struct.mm_mt` (Maple Tree) | Maple Tree와 구형 `mmap` 리스트 모두 지원 및 `map_count` 검증 |
| 파일 페이지 캐시 | `< 5.16`: `address_space` 내 `struct page` | `>= 5.16`: `struct folio` (`_nr_pages`) | ISF의 `folio` / `page` 필드를 확인해 물리 주소 변환 자동 선택 |
| 파이프 링버퍼 | `< 5.5`: `curbuf`, `nrbufs`, `buffers` 및 단일 `tmp_page` 포인터 | `>= 5.5`: `head`, `tail`, `ring_size` 및 `tmp_page[2]` 포인터 배열 | 링 인덱스 계산과 `tmp_page` 단일/배열 읽기를 자동 분기 |
| 프로세스·파일 Capabilities | `< 6.3`: `kernel_cap_struct.cap[2]` (32비트 2개 배열) | `>= 6.3`: `kernel_cap_t.val` (64비트 정수) | 두 구조를 모두 64비트 비트마스크로 정규화하여 비교 |
| ARP 이웃 테이블 (`arp_tbl`) | `< 6.18`: `neigh_hash_table.hash_buckets` + `neighbour.next` | `>= 6.18`: `neigh_hash_table.hash_heads` + `neighbour.hash.next` | 동적 버킷 배열에서 포인터 체인과 `hlist_node` 오프셋을 자동 구분 |
| `fsnotify_obj_type` 상수 | 커널 5.10/5.15에서 `VFSMOUNT=2`, 4.18 및 6.1+에서 `VFSMOUNT=1` | ISF `enums.fsnotify_obj_type`에 정의 | 하드코딩 대신 ISF 열거형 상수를 직접 읽어 분기 |
| RHEL/Rocky KABI 매크로 | `RH_KABI_REPLACE`로 인한 동일 오프셋·동일 타입 익명 유니온 중복 필드 | 표준 단일 필드 | `RelationLayout.compile`에서 동일 `(offset, kind)` 중복 매칭 정규화 |

### 시스템 콜 번호와 인자

Linux 공식 `syscall_64.tbl`의 native x86-64 전체 386개 번호·이름을 `kernel_analyzer/relations/syscall_x86_64.json`에서 읽고, 369개 시스템 콜의 고정 인자 선언을 `syscall_arguments_x86_64.json`에서 읽어 해석합니다. 저장된 번호와 실제 커널 호출 경로(ORC 언와인더로 복원한 커널 스택 프레임)가 일치할 때만 `syscall`, `syscall_name`, `syscall_raw_arguments`, `syscall_details`를 확정합니다.

## 터미널 복구

```powershell
python -m kernel_analyzer terminal --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/terminal_001
python -m kernel_analyzer terminal -f inputs/memory.lime -s inputs/isf.json --pid 7306 -o outputs/terminal_002
```

프로세스의 제어 터미널과 열린 파일을 따라가고, 양쪽 연결이 맞는 가상 터미널(PTY)에서 입력·출력 버퍼(`n_tty_data.read_buf` 등)와 호스트 가상 콘솔(`vc_cons`, `vc_data`)을 읽습니다. x86-64 커널 22개 빌드(Linux 4.18 ~ 7.3)의 66개 PTY에서 출력 55,542바이트와 80×24 화면 126,720칸의 글자·색상 속성·커서 일치를 검증했습니다.

별도 네트워크 분석은 프로세스 leader와 그 스레드의 FD 표를 확인합니다. IPv4/IPv6 TCP/UDP에 더해 AF_UNIX 소켓 이름, 상대 커널 포인터와 큐 상태도 기록합니다. 한 sk_buff의 일부가 수집되지 않았으면 읽힌 구간마다 원래 위치를 붙여 보존합니다. TCP 순서 번호를 확인할 수 있으면 각 수신 구간도 별도로 내보냅니다. 중간의 빈 구간을 채우거나 전체 통신으로 표시하지 않습니다. 큐의 순방향 포인터가 가리킨 sk_buff의 역방향 연결이 맞지 않으면 바이트 후보를 별도 보존하지만 해당 소켓의 내용으로 귀속하지 않습니다. 결과의 스레드별 FD 표 수와 부분 버퍼 상태를 확인하세요.

## 심층 검사 범위와 부분 입력

코드 비교와 익명 실행 메모리 검사의 기본 한도는 각각 16,384쪽입니다. `--max-pages-per-vma`, `--max-compared-pages`, `--max-anon-exec-pages`로 조절할 수 있습니다. 프로세스 내부 검사는 기본 4,096개 스레드, 명령행 64KiB, 환경변수 128KiB를 허용합니다. `--max-threads`, `--max-argv-bytes`, `--max-env-bytes`, `--max-stack-words`, `--max-syscall-peek-bytes`로 바꿀 수 있습니다. 적용한 값은 결과의 `analysis_limits`에 남습니다. 한도 때문에 빠진 자료가 있으면 완료로 표시하지 않습니다.

PodDump가 저장 완료 시각과 읽힌 구간을 남긴 부분 Core도 사용할 수 있습니다. 새 PodDump가 남긴 `core_sha256`이 있으면 이를 확인한 뒤 읽습니다. Core와 커널 덤프는 별도 시각의 자료입니다. PID·프로세스 시작 시각이 맞아도 그 사이에 실행 파일을 바꾸지 않았다는 사실까지 증명되지는 않습니다. 비교 결과에는 자료의 출처와 수집 시점 관계를 함께 남깁니다.

프로세스 내부 값은 커널 덤프와 Core의 조각을 이어 붙여 만들지 않습니다. 한 수집본의 연속 구간을 사용하며, 다른 수집본의 확보 범위는 `observations`로 구분합니다. 코드 비교·실행 상태·파일 복구는 스레드별 실제 주소 공간을 확인하고 같은 공간은 한 번만 분석합니다. 대표 프로세스의 Core를 다른 스레드 주소 공간에 대입하지 않습니다. 코드와 peek의 `address_spaces`, `thread_owners`에서 각 결과의 소유자를 확인할 수 있습니다.

이전 `kernel_analyzer.web_checks.code/isolation/memfd` 명령은 같은 이름으로 실행할 수 있지만, 이제 `forensics`와 같은 구현·JSON을 사용합니다. Python 코드에서 예전 검사 클래스를 직접 가져왔다면 `kernel_analyzer.forensics`의 해당 API로 바꿔야 합니다. 별도 분석 규칙 두 벌을 유지하지 않습니다.

파일 복구는 대표 프로세스와 스레드의 서로 다른 메모리 공간을 확인하고, 같은 공간은 묶어서 소유 스레드를 기록합니다. 웹 memfd 검사는 함수 이름표가 없을 때 ELF가 알려 주는 실행 구간을 표시하며 함수 경계는 미확인으로 남깁니다. 명령어 해석기가 없으면 원문 바이트만 보여 줍니다.

## 프로세스 관계의 기능별 실행

프로세스 관계(`relations`) 내부의 세부 기능도 `--feature`로 선택해 실행할 수 있습니다.

```powershell
python -m kernel_analyzer relations --feature network --case inputs/capture -s inputs/isf.json --pid 7306 -o outputs/socket_relations
```

| `--feature` | 제공하는 정보 |
|---|---|
| `identity` | 이름, 노드·컨테이너 PID, 부모·자식, cgroup·Pod·컨테이너 소속, 프로세스 누적 I/O·권한(`accounting`) |
| `network` | 열린 소켓, 주소·상태, 상대(`peer_pid`·`peer_cred`)와 NAT 후보, 소켓 내용, 네임스페이스 인터페이스·ARP·`TIME_WAIT`(`network_topology`) |
| `files` | 열린 파일·파이프, 보유자, 파일 매핑·관련 내용, 마운트 네임스페이스 닫힌 파일·삭제 파일(`vfs_dcache`) |
| `memory` | 주소 공간, 메모리 구간, 보유자와 선택 물리 공유 |
| `activity` | 스레드의 현재 커널 호출·인자·요청 버퍼와 참조 자원(`epoll`, `eventfd`, `inotify` 감시 경로, `timerfd` 주기, 파이프 잔류 바이트) |
| `pending` | UNIX 전달 대기 파일(`SCM_RIGHTS`)과 `io_uring` 등록 파일 |
| `execution` | 실행 파일·실행 매핑과 현재 `ptrace` 관계 |
| `all` | 위 기능 전체 및 커널 `printk` 요약, `runtime_bridge.json` 생성 (기본값) |

## 복구 파일의 선택 저장 및 네트워크 조회

```powershell
# 복구 가능 파일 목록 확인 및 선택 저장
python -m kernel_analyzer.recovery --browse outputs/run_001/files --no-interactive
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

# 네트워크 증거 및 kTLS 인증 복호화 결과 조회
python -m kernel_analyzer.network --show outputs/run_001/network
python -m kernel_analyzer.network --show outputs/run_001/network --socket-limit 4 --limit 3 --body-lines 4
python -m kernel_analyzer.network --show outputs/run_001/network --detail decrypted-1 --strings
```

CLI는 수집본 식별 정보, 분석 상태, 현재 IP와 UNIX 소켓 일부, 결과별 소유 관계와 본문 미리보기를 순서대로 표시합니다. 소켓은 기본적으로 각 종류에서 6개씩 표시하며 --socket-limit 0으로 전체를 볼 수 있습니다. --color auto가 기본이며 --color always 또는 --color never로 바꿀 수 있습니다. 저장되는 output.txt에는 색상 제어 문자를 넣지 않습니다. --evidence를 지정하면 전체 덤프 해시, 항목 SHA256과 출처 상세를 표시합니다. --strings는 검증된 텍스트만 출력합니다.

평문 후보, TLS 형식 후보, 인증 복호화 성공을 구분합니다. 커널이 암호화를 맡는 kTLS의 실제 문맥과 키·순서 상태가 남아 있고 AES-GCM 인증 검사를 통과한 TLS 1.2·1.3 소프트웨어 송신 레코드를 원문으로 제공합니다. AES-128·256을 지원합니다. TLS 1.3은 현재 키를 설정한 뒤의 순서 범위를 역순으로 확인하며, 여러 키에 기회를 번갈아 주고 전체 인증 시도 예산을 지킵니다. 인증한 원문 안의 내용 종류와 끝의 채움 바이트도 분리합니다. 수신 키·장치 오프로딩·임의 사용자 공간 TLS 키 탐색은 지원하지 않습니다. 키 원문을 보고서에 별도 필드로 기록하지 않습니다.

관계 분석에서 파일 캐시의 관측 바이트가 모두 있어도 페이지가 PG_uptodate 상태로 확인되지 않으면 완전한 파일 본문으로 표시하지 않습니다. peek의 저장된 시스템 콜 번호는 호출 경로 검증과 다르므로 별도 미검증 상태로 표시합니다. PodDump 기록으로 peek 또는 forensics 대상을 지정하면 같은 덤프의 프로세스 식별값을 대조한 대상만 심층 검사합니다. 보조 Core는 PodDump schema 2의 완료된 프로세스 행과 수집 범위 완료가 확인된 경우에만 후보로 선택합니다. Core의 PT_LOAD 주소와 파일 오프셋도 manifest의 수집 구간과 대조합니다.

TCP 순서 공백이나 충돌을 숨겨 전체 통신처럼 연결하지 않습니다. HTTP/1 해석은 확인한 바이트와 지원한 길이 규칙 안에서 수행합니다. DNS 질문과 일부 응답 레코드, HTTP/2 프레임과 HPACK 헤더, gRPC 메시지와 CRI runtime.v1 필드를 제한된 범위에서 해석합니다. AF_NETLINK의 소유자와 제어 메시지, AF_PACKET의 인터페이스 연결과 수신 큐, TPACKET V1/V2/V3 RX/TX 링도 조사합니다. [관리 통신 확장과 검증 범위](docs/management_protocols.md)를 참고하세요. 누락된 HPACK 상태나 요청 경로를 추정하지 않으며, Generic Netlink의 동적 family 식별과 공식 스키마, Netfilter, Audit 및 확장 ACK를 해석합니다. 스키마가 없는 확장은 원문으로 유지합니다. [커널 빌드 호환성 조사](docs/network_compatibility.md)에서 실제 검증 공백을 확인할 수 있습니다. 응용 프로토콜 해석은 확인된 바이트의 형식 판단이며 전체 거래의 복원을 뜻하지 않습니다. 복구 결과에는 메모리의 원문 바이트가 들어가므로 공유할 때 실제 내용을 확인해야 합니다.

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
| `kernel_analyzer/relations/` | 프로세스 관계 파이프라인(`analysis_pipeline.py`), 파일·소켓·메모리·호출·보류 자원·실행 문맥, 누적 I/O·권한 계보(`process_accounting.py`), 하향 VFS dcache(`vfs_dcache.py`), 네트워크 토폴로지·ARP·`TIME_WAIT`(`network_topology.py`), JSON 조회(`process_output.py`) |
| `kernel_analyzer/runtime_bridge/` | CPython·Native(C/C++/Rust)·Go 등 런타임 분석기와 커널 증거를 O(1)로 연결하는 `KernelRuntimeBridge` (`bridge.py`) |
| `kernel_analyzer/system/` | 커널 `printk` 링버퍼(`prb`) 및 구형 `log_buf` 복원·보안 알림 분류(`printk.py`) |
| `kernel_analyzer/network/` | 소켓 큐, 텍스트 해석, TLS 인증, 응용 데이터와 출력 |
| `kernel_analyzer/recovery/` | 매핑·파일 캐시 복구, 목록·선택 저장, 프로세스 연결과 검증 |
| `kernel_analyzer/terminal/` | PTY 입출력·호스트 콘솔·파이프 조각 복구와 출처·누락 기록 |
| `kernel_analyzer/forensics/` | 코드 변경·익명 실행, `memfd` 공유, 격리·자격 상태, 커널 포인터 기반 프로세스 내부 확인 |
| `kernel_analyzer/cli.py` | 공통 실행 인자, 모듈별 실행과 통합 결과(`result.json`, `runtime_bridge.json`, `links.json`) |
| `kernel_analyzer/links.py` | 같은 덤프의 inode·소켓 주소에 근거한 결과 연결 |
| `web/` | 로컬 분석 웹 서버·화면·실행 설정 예제 |

저장소 최상위 구성은 다음과 같습니다.

```text
kernel_analyzer/
web/
README.md
.gitignore
```

덤프·ISF·분석 결과와 일회성 실험 코드는 배포 저장소에 포함하지 않습니다. 소켓·파일·메모리 관계나 시스템 콜 인자만으로 실제 통신 완료나 공격을 단정하지 않고, 모든 복구 결과에 커널 구조체 주소·물리 오프셋·검증 상태를 함께 기록합니다.
