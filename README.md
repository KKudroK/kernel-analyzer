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

분석 대상은 Linux x86-64(4.18 ~ 7.x)입니다. 4단계·5단계 페이지 표와 4KiB·2MiB·1GiB 매핑을 지원하며, 수집 기록의 커널 심볼 주소·배너·직접 매핑 기준을 대조합니다. 필요한 구조나 수집 페이지가 없으면 실패 또는 부분 분석으로 기록합니다.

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
   - 각 프로세스의 `mnt_namespace.root`에서 시작해 자식 디렉터리 엔트리(`dentry`) 트리를 하향 탐색하여, 현재 어떤 프로세스도 FD로 열고 있지 않은 **닫힌 일반 파일(`closed_regular_files`)**, **삭제된 파일(`unlinked_dentries`, `i_nlink == 0`)**, **조회 실패 흔적(`negative_dentries`, `d_inode == 0`)**을 찾아내고 페이지 캐시(`i_mapping`)에 상주하는 파일 본문 미리보기를 함께 복원합니다.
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
python -m kernel_analyzer.recovery verify --case inputs/capture --result outputs/selected_files

# 네트워크 증거 및 kTLS 인증 복호화 결과 조회
python -m kernel_analyzer.network --show outputs/run_001/network
```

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
