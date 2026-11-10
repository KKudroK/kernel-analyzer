# 네트워크 분석 커널 호환성 검증

## 2026-11-10 CRI와 Netlink 의미 해석 보완 결과

기존 수집 파일을 변경하거나 VM을 새로 실행하지 않고 기준 9개와 추가 9개, 총 18개 수집본을 다시 분석했습니다. 최신 결과는 network-validation/results의 각 커널별 semantics-v2-baseline과 semantics-v2-extra입니다. 아래 2026-11-09 기록의 추가 덤프 미대조 상태는 이번 항목에서 갱신합니다.

| 검증 | 결과 |
|---|---|
| 기준 덤프 | 9개 모두 기존 53/53 대조 통과 |
| 추가 Netlink 덤프 | 272개 응답의 FD/소켓 객체, sequence, 원문 바이트 대조 및 파싱 통과 |
| 추가 응답의 알려진 시험 값 | WireGuard 이름/허용 IP/접두사, OVS 이름, netdev ifindex, accounting 이름 등 실제 존재하는 44개 값 대조 통과 |
| 회귀 검사 | 203개 통과 |
| 기준 분석 종료값 | 기존과 같이 2. 짧은 RX 슬롯의 패킷 잘림 때문에 응용 분석 partial |
| 추가 분석 종료값 | 9개 모두 0 |

CRI에는 모든 Protobuf scalar 형식, packed 반복 값, scoped enum 이름, 관측 바이트와 분리된 proto3 기본값 표기를 추가했습니다. Netlink에는 공식 소스 근거가 있는 331개 scalar 매핑과 상태 객체/중첩/고정 구조 해석을 추가했습니다. 정확한 구현 범위는 management_protocols.md를 참고하십시오.

중요한 검증 구분: 기존 CRI 덤프에는 StartContainer 시험 메시지만 있으므로 새 double/packed/enum 조합은 독립 합성 검사로 검증했습니다. 기존 덤프 재분석 통과를 해당 필드의 실덤프 검증으로 표현하지 않습니다. Netlink의 빈 응답이나 커널 오류도 원문 대조에는 포함되지만 해당 객체의 의미 검증에는 포함하지 않습니다. 예를 들어 보존된 OVS flow/vport 요청은 -19 오류여서 실제 flow/vport 객체 본문을 검증할 수 없습니다. 일부 커널의 계열 조회 -2, accounting/ipset -22 응답도 동일하게 구분합니다.

실제로 범용 의미 복원이 어려운 부분은 정의를 확보하지 못한 외부 모듈의 고유 바이너리 형식, 등록되지 않은 계열/버전, nftables 레지스터에 담긴 임의 바이트의 상위 자료형입니다. 정확한 스키마 또는 해당 규칙/메시지 문맥 없이는 IP/정수/문자열을 확정하지 않고 원문을 보존합니다. 덤프에 존재하지 않는 메시지나 누락된 페이지 역시 구현만으로 검증하거나 복원할 수 없습니다. 이는 알려진 scalar 필드 미구현과 구분합니다.

재현 도구: reanalyze_semantics.py는 18개 기존 수집본을 분석하고, verify_semantics.py는 결과를 대조합니다. 상세 결과는 network-validation/records/semantics-validation.json, 회귀 로그는 semantics-tests-final.log입니다. 공식 스키마와 소스는 network-validation/cri-api-v0.34.0.proto 및 source/linux-6.8에 보존했습니다. 스키마 생성 도구는 scripts/build_protocol_tables.py, build_netlink_tables.py, build_netlink_semantics.py입니다.

자료형 규칙은 [Protobuf 공식 인코딩 문서](https://protobuf.dev/programming-guides/encoding/), [고정 CRI 스키마](https://raw.githubusercontent.com/kubernetes/cri-api/v0.34.0/pkg/apis/runtime/v1/api.proto), [Linux 6.8 공식 소스](https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.tar.xz)를 기준으로 합니다.

## 2026-11-09 기준 검증 기록

배포판 이름이나 버전별 고정 오프셋 대신, 실제 캡처 빌드와 일치하는 ISF의 구조체, 필드, 배열 원소형, enum으로 경로를 선택합니다. 같은 버전 번호라도 배포판 백포트와 커널 설정이 다르면 별도 검증이 필요합니다.

## 요청한 빌드의 검증 상태

| 배포판 | 커널 빌드 | 이번 작업의 실덤프 실행 검증 |
|---|---|---|
| Rocky Linux 8 | 4.18.0-553.184.1.el8_10 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Rocky Linux 9 | 5.14.0-687.65.1.el9_8 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Rocky Linux 10 | 6.12.0-211.73.1.el10_2 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| AlmaLinux 9 | 5.14.0-687.66.1.el9_8 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| AlmaLinux 10 | 6.12.0-211.74.1.el10_2 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Amazon Linux 2023 | 6.1.189-236.400.amzn2023 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Amazon Linux 2023 | 6.12.113-138.209.amzn2023 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Amazon Linux 2023 | 6.18.56-125.164.amzn2023 | 수집/무결성 통과, 66개 소켓, 53/53 대조 |
| Ubuntu AWS | 6.8.0-1067-aws | 수집/무결성 통과, 66개 소켓, 53/53 대조 |

2026-11-09 실제 공식 커널을 격리 VM에서 실행하고 작업 폴더의 KernelDump와 PodDump 소스로 빌드한 수집기를 사용했습니다. 정확한 ISF 배너, 수집기 바이너리/소스 해시, 반출 파일 해시를 대조했습니다. 기준 수집본은 rocky8-v2와 나머지 8개 커널의 v1입니다. 각 KernelDump 수집, 자체 verify 및 PodDump 수집 종료값은 0입니다. 기준 시험은 같은 덤프의 PID/FD와 소켓 객체를 따라 복구 바이트를 대조했습니다. 모든 배포판/빌드의 네트워크 전체를 인증한 것은 아닙니다.

분석기 회귀 검사 188개, KernelDump 94개, PodDump 72개가 통과했습니다. 합성 검사에는 TX 상태/경계, 확장 ACK, 중첩 Netfilter/WireGuard 속성, multipart, ISF 구조 차이가 포함됩니다. 실덤프 시험과 합성 검사는 구분합니다.

기준 실덤프에서는 IPv4/IPv6 TCP HTTP, TCP와 UNIX의 HTTP/2 gRPC CRI 시험 메시지, UDP DNS, UNIX stream/dgram/seqpacket 및 일부 소비된 데이터, PACKET RX/TX V1/V2/V3, TX 잔존/대기 상태, RAW/DGRAM 사용자 지정 오프셋과 virtio 헤더를 확인했습니다. Netlink는 링크/주소/라우팅/neighbor/qdisc, nlctrl, Audit 상태, nftables 테이블, conntrack 조회와 오류 응답을 포함합니다. 빈 조회나 오류 응답 복구는 대상 객체의 본문 검증과 다릅니다.

소켓 구조 결과는 complete_within_scope입니다. 작은 RX 링 슬롯에서 잘린 패킷이 있어 응용 분석은 partial, 네트워크 CLI 종료값은 2입니다. 이를 완전한 통신 복구로 표시하지 않았습니다. PodDump manifest를 사용하는 관계 분석은 수정 후 9개 모두 complete입니다. Rocky 8은 rocky8-relations-fixed 결과를 사용합니다.

이번에 KernelDump의 AF_NETLINK/AF_PACKET 메타데이터 및 제한된 RX/TX 링 페이지 수집을 추가했습니다. 구형 real_start_time, 익명 구조체 내부 UDP/TCP 큐, skb 조각, PACKET 옵션 enum과 kTLS 포인터 배치를 수정했습니다. Netlink의 IPv6 통계 개수, 설정 배열 워드 크기, 버전별 통계 길이, C 패딩과 IPv6 주소도 보완했습니다. 관계 분석에서는 주소 0인 미정의 모듈 심볼을 배제합니다. PodDump 소스는 변경하지 않았습니다.

## 구현한 호환성 분기

| 경로 | 선택 근거 |
|---|---|
| 공통 메모리 필드 | ISF의 임베디드 구조체 경로 지원, 포인터를 암묵적으로 건너뛰지 않음 |
| TCP/UDP skb 조각 | 실제 frags 배열 원소형과 netmem, bio_vec, page.p, page 구조를 구분 |
| TCP 큐 | 전용 재전송 트리 유무, out_of_order_queue의 리스트/트리 구조를 구분 |
| UDP 큐 | 해당 구조체에 reader_queue가 존재하는지 확인 |
| UNIX | unread consumed 필드와 객체 연결을 검사, 없는 필드를 0으로 대체하지 않음 |
| AF_PACKET TX | 구형 tp_tx_has_off와 신형 flags enum, has_vnet_hdr와 vnet_hdr_sz를 구분 |
| Generic Netlink | 같은 덤프의 IDR에서 XArray/구형 radix-tree를 구분, 또는 커널 발신 nlctrl 관측 사용 |
| TLS | 기존 키/알고리즘/구조 검증 유지, 필드 존재만으로 복호화 성공을 선언하지 않음 |

network 결과의 decoder.network_layout에 기능별 필드 검사를 기록합니다. 단독 검사는 Python 모듈 kernel_analyzer.network.compatibility에 --symbols와 하나 이상의 ISF 경로를 전달해 실행합니다. runtime_verified는 이 정적 검사에서 항상 false입니다.

## 실제로 남은 조건과 한계

현재 주 네트워크 주소 변환은 Linux x86-64, little-endian, 4단계 페이지 테이블, 4 KiB 기본 페이지에 한정됩니다. ARM64와 LA57 전체 지원은 별도 주소 변환 및 부트스트랩 구현이 필요합니다. relations의 일부 주소 변환이 LA57을 처리한다는 사실이 주 네트워크 경로의 LA57 지원을 뜻하지 않습니다.

ISF만으로는 전처리 상수, 외부 모듈의 메시지 의미, NIC 장치 메모리, 누락된 페이지를 알아낼 수 없습니다. NET_IOV 장치 조각은 RAM 페이지로 오인하지 않고 미지원으로 표시합니다. 해석 가능한 TX 슬롯도 송신 완료의 증거가 아니며, 수집되지 않은 큐와 링 페이지는 분석기 수정만으로 복구할 수 없습니다.

9개 커널 모두에서 TLS 1.2/1.3 소프트웨어 kTLS TX AES-128/256-GCM의 네 가지 원문을 인증하고 시험 바이트와 일치함을 확인했습니다. 사용자 공간 TLS, kTLS RX, 하드웨어 오프로딩, WireGuard/IPsec 데이터 평면 복호화는 검증 범위가 아닙니다.

검증 환경은 공식 커널/모듈과 최소 initramfs, Pod 형태의 실제 cgroup 및 시험 프로세스입니다. 배포판 전체 사용자 공간이나 실제 kubelet/containerd/CNI 클러스터는 아닙니다. 다양한 CRI 메서드, Netlink 모든 명령/속성, libpcap 운영 조합, 실제 PACKET SENDING/WRONG_FORMAT 순간과 외부 전달은 실덤프 검증이 완료되지 않았습니다. 수집은 순차적이고 비원자적이며 정책 밖 메모리와 과거 통신 전체를 보장하지 않습니다.

추가 extra 수집에서는 실제 WireGuard 피어와 Open vSwitch datapath를 생성하고 ethtool/netdev/MPTCP 및 기타 Netlink 응답을 조사했습니다. 제공되지 않은 계열, 빈 결과와 오류도 보존했습니다. 사용자 요청으로 여기서 확대를 중단했으며, 추가 수집본 전체의 원시 응답 및 의미 대조 완료를 주장하지 않습니다. 누락된 모듈 패키지와 장치 의존 기능도 남아 있습니다.

## 결과 위치

작업 폴더의 network-validation/symbols에 9개 ISF, cases에 실제 KernelDump/PodDump와 시험 기록, results에 복구 파일을 보존했습니다. 기준 분석은 각 커널의 final 결과를 사용합니다. records/network-matrix-validation.json에 9개 커널의 53개 항목별 대조가 있고, records/*-capture.json에는 해시와 수집 종료값이 있습니다. verify_matrix.py와 verify_exports.py로 기존 결과를 재대조할 수 있습니다.

collectors에는 사용한 실행 파일과 최종 성공 테스트 로그가 있습니다. build-results 및 중간 결과에는 초기 실패 기록도 남아 있으므로 최종 성공 근거와 구분하십시오. records/collector-build-verification.json이 실행 파일과 소스의 일치 근거입니다.
