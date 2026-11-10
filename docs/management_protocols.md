# 컨테이너 관리 통신과 커널 네트워크 활동

2026-11-10 기준 오프라인 분석 기능입니다. 지정된 9개 커널의 기존 기준/추가 수집본 18개를 재분석했습니다. 실제 덤프에 존재하는 메시지 검증과 합성 바이트의 자료형 검사를 구분하며, 결과는 [커널 호환성 검증](network_compatibility.md)에 기록합니다.

## 지원 경로

| 대상 | 구현한 해석 | 근거가 부족한 경우 |
|---|---|---|
| gRPC / CRI | TCP 수신 및 송신 연속 구간, 검증된 UNIX 스트림 수신 큐, HTTP/2 HEADERS와 CONTINUATION, HPACK 정적/동적 표와 Huffman, DATA 프레임 사이의 gRPC 메시지, gzip, CRI runtime.v1 필드 | 동적 표의 과거 항목, 앞선 헤더, 메시지 시작 위치, RPC 메서드를 추정하지 않음 |
| AF_NETLINK | 소유자와 큐, RTM, 확장 ACK, 중첩 속성, Generic family 식별과 스키마, Netfilter, Audit, multipart 관측 연결 | 알 수 없는 속성과 프로토콜 본문은 원시 바이트로 유지 |
| AF_PACKET | 소유자, 인터페이스 연결, 수신 큐, RX/TX 링 설정, TPACKET V1/V2/V3 RX 및 TX 본문 | 누락된 설정이나 페이지는 부분 분석, TX 상태와 송신 완료를 구분 |

기존 network 및 all 실행 경로에 적용됩니다. 추가 패키지는 필요하지 않습니다. relations에서도 새 소켓 메타데이터와 큐 내용의 출처를 기록합니다. 상세 프로토콜 해석과 링 본문은 network/evidence.json에 있고, 웹의 소켓 자료에도 새 메타데이터가 전달됩니다.

## gRPC와 CRI

CRI는 소켓 주소 계열이 아니라 gRPC 위의 응용 프로토콜입니다. 기존 TCP/UNIX 바이트를 HTTP/2 스트림별로 해석합니다. 패킷, 소켓, 방향과 누락 구간 사이에 HPACK 상태를 공유하지 않습니다. 시작 HEADERS가 없는 DATA나 확인하지 못한 동적 인덱스는 오류로 남깁니다. PUSH_PROMISE와 HTTP/3은 지원하지 않습니다. HTTP/2 전체 규격의 적합성 검사기를 대체하지 않습니다.

요청에서 확인한 서비스와 메서드 경로가 고정 스키마와 맞아야 CRI 필드 이름을 붙입니다. 응답은 같은 소켓의 반대 큐 방향 또는 상호 연결 포인터가 일치하는 UNIX 소켓의 반대 방향에서, 같은 스트림 ID의 요청 경로가 하나로 확인될 때 연결합니다. 요청의 증거 ID를 응답에 남깁니다. PID, 프로세스 이름, 포트나 소켓 이름만으로 연결하지 않습니다. 응답만 남아 있으면 일반 Protobuf 필드로 유지합니다.

스키마는 Kubernetes cri-api v0.34.0의 runtime.v1 api.proto에 고정했습니다. 문자열, bytes, signed/unsigned/zigzag 정수, fixed32/64, sfixed32/64, float/double, packed/unpacked 반복 값, 중첩 메시지와 map 항목을 해석합니다. 중첩 enum의 범위를 확인해 이름을 붙이며 알 수 없는 enum 숫자는 그대로 보존합니다. NaN/Infinity는 JSON 숫자로 강제하지 않고 원시 바이트와 명시적 표기로 남깁니다. 원문 해시와 필드 위치도 유지합니다.

생략된 proto3 필드의 기본값은 schema_defaults에 별도로 표시하며 wire_present=false와 proto3_default_not_observed_on_wire 근거를 붙입니다. 이는 덤프에서 읽은 값이 아니며 메시지 필드의 존재를 만들어내지 않습니다. 새 버전의 알 수 없는 필드는 번호와 원시 값으로 유지합니다. gRPC JSON과 gzip 이외의 압축 형식은 이번 작업 대상이 아니며 기존 미지원 상태입니다.

헤더 블록은 64KiB, 스트림 본문과 개별 메시지는 1MiB, 메시지는 128개, Protobuf 중첩은 12단계와 필드 4,096개로 제한합니다. HTTP/2는 한 구간에서 최대 64개 프레임을 확인합니다. 일부가 누락되거나 해석 한도에 도달하면 상태와 오류를 남깁니다. 인증 복호화된 TLS 바이트도 기존 응용 해석을 거치지만, TLS와 일반 큐 사이의 방향 대응을 추정해 CRI 응답을 연결하지는 않습니다.

요청 내용, 관측한 응답과 grpc-status는 각각 별도의 증거입니다. 요청을 찾았다는 사실만으로 컨테이너 생성/시작/중지의 실행이나 성공을 판정하지 않습니다.

## Netlink

Netlink 프로토콜 번호는 TCP/UDP 번호와 별도의 이름 공간입니다. 예를 들어 AF_NETLINK의 번호 6을 TCP로 해석하지 않습니다. port ID는 프로세스 PID로 취급하지 않습니다. 목적지 port ID 0은 커널 포트 식별이며, 메시지 헤더의 port ID와 커널 skb 제어 영역에서 읽은 송신 port ID를 구분합니다.

NETLINK_ROUTE에서는 링크, 주소, 라우팅, 이웃의 고정 헤더와 주요 속성을 해석하고, Linux 6.8 공식 YNL의 rt-link, rt-addr, rt-route, tc 스키마를 적용합니다. ACK는 capped 여부, 복사된 요청 길이, 확장 오류 문자열과 속성 위치를 검증합니다. 중첩 속성은 길이와 재귀 예산을 검사합니다.

Generic family는 같은 덤프의 genl_fam_idr 또는 skb 송신 port ID가 0인 nlctrl 메시지로 식별합니다. ID/이름/헤더 크기가 충돌하면 추정하지 않습니다. devlink, dpll, ethtool, fou, handshake, mptcp_pm, netdev, nfsd, ovs_datapath, ovs_flow, ovs_vport의 공식 YNL 스키마와 WireGuard UAPI 해석을 제공합니다. 동적 ID 숫자를 고정 family 이름에 연결하지 않습니다. 미등록 스키마의 family는 헤더, 속성 원문과 관측한 정책을 남깁니다. 요청 검증 정책을 응답 스키마라고 단정하지 않습니다.

Netfilter는 conntrack/expectation, NFQUEUE, NFLOG, OSF, ipset, accounting, timeout, helper, nftables, compat, hook의 공통 헤더와 UAPI 속성 이름을 처리합니다. conntrack tuple/IP/포트, nftables expression, counter, verdict, NFQUEUE packed 헤더, 프로토콜별 timeout 등에 형식별 해석을 적용합니다. UAPI에 타입이 명확하지 않은 속성, 확장 expression과 모듈 고유 본문은 원문으로 남습니다. 모든 서브시스템의 모든 속성을 의미 수준까지 해석한다는 뜻은 아닙니다.

2026-11-10에 공식 Linux 6.8 소스의 명시적 scalar 접근을 근거로 331개 속성 자료형/바이트 순서 매핑을 추가했습니다. netlink_semantics.json에 출처 파일 해시, 줄 번호, 접근 함수를 기록합니다. nftables 상태 객체, 동적 set expression, range/bitwise/trace, helper 정책, hook의 nftables/BPF 분기, OSF fingerprint, NFLOG 고정 구조, conntrack TCP flags와 Generic Netlink scalar 배열을 보완했습니다. 스키마 생성기가 실제 속성인 NFCTH_POLICY_EXPECT_MAX를 제외하던 문제도 수정했습니다.

Audit는 상태, 설정, 규칙 배열과 문자열 버퍼 경계, signal 정보, 텍스트 이벤트의 반복 키와 이벤트 식별자를 해석합니다. multipart는 같은 소켓/큐/발신 port/목적지 그룹/sequence 안에서 연결하고 DONE, 오류, 중단, 순번 재사용을 표시합니다. DONE이 남았어도 앞선 메시지 전체가 수집되었다고 판정하지 않습니다.

정렬, 메시지 길이, 속성 길이를 검증하고 개별 datagram 경계를 유지합니다. 잘린 메시지를 다음 skb와 붙이지 않습니다. 메시지는 128개, 메시지별 속성은 128개로 제한합니다.

## 패킷 소켓과 링

인터페이스 인덱스는 해당 네트워크 공간 안의 값입니다. cached_dev를 읽을 수 있으면 소켓과 장치의 네트워크 공간 및 인덱스를 대조한 뒤 이름을 기록합니다. RAW 소켓의 Ethernet 헤더는 장치 종류가 Ethernet 또는 loopback으로 확인된 경우에만 해석합니다. DGRAM 소켓은 링크 헤더 없는 바이트로 취급합니다. 헤더의 IP, 포트와 파일 소유자를 패킷의 송신자라고 연결하지 않습니다.

RX 링은 ISF의 packet_sock, packet_ring_buffer, pgv를 따라갑니다. x86-64 Linux UAPI에 맞춰 TPACKET V1/V2/V3를 읽고, USER 소유 상태인 RX 프레임/블록만 복구합니다. 현재 커널 소유 슬롯의 오래된 바이트는 패킷으로 승격하지 않습니다. 블록, 프레임, snaplen, 다음 레코드의 범위를 확인하고 원본 덤프의 물리 출처와 해시를 기록합니다. 링의 인덱스 순서는 과거 통신의 시간 순서가 아닙니다.

TX는 tp_snaplen 대신 tp_len을 사용하며, PACKET_TX_HAS_OFF와 소켓 형식에 따라 tp_mac/tp_net 또는 기본 위치를 선택합니다. V3 TX는 RX 블록 형식이 아닌 고정 슬롯이며, tp_next_offset이 0이 아니면 유효한 TX 본문으로 해석하지 않습니다. virtio 헤더 설정도 확인합니다. AVAILABLE의 남은 바이트는 잔존 후보이며 SEND_REQUEST, SENDING, WRONG_FORMAT과 구분합니다. 어느 상태도 실제 전달 완료를 증명하지 않습니다. 설정이 없어 본문을 확정하지 못한 슬롯은 전체 원문과 물리 출처를 별도 저장합니다.

링당 최대 64개 블록을 조사하며 기존 네트워크 읽기 예산과 버퍼 크기 한도를 공유합니다. 읽을 수 없는 블록은 부분 상태로 남기고 다음 블록을 확인합니다. 링의 모든 과거 패킷, NIC 큐와 장치 오프로딩 영역은 복원하지 않습니다. TX 소켓의 현재 바인딩과 sendto 호출이 지정했을 실제 목적지를 동일시하지 않습니다.

## 수집과 검증 범위

이번 작업에서는 KernelDump에 AF_NETLINK/AF_PACKET 메타데이터와 제한된 RX/TX 링 페이지 수집을 추가했습니다. 소유 관계와 포인터를 재검증하고 정책 한도를 적용합니다. 기존 수집본에 큐나 링 페이지가 없으면 분석기만으로 복구할 수 없습니다. PodDump 소스는 변경하지 않았습니다. 9개 정확한 커널의 실제 검증 범위는 [커널 호환성 검증](network_compatibility.md)에 기록했습니다.

합성 검사는 RFC HPACK 예제, 손상된 Huffman, 동적 표 누락, 분할 프레임, CRI 중첩 필드, 압축 확장 한도, 요청/응답의 방향과 객체 일치, 잘린 Netlink 메시지, 프로토콜 번호 충돌, 링 경계와 물리 출처, 공유 읽기 예산을 포함합니다. 기존 검사와 함께 전체 테스트를 실행합니다. 이 결과를 실제 Kubernetes/CNI/libpcap 수집 성공으로 확대하지 않습니다.

## 공식 자료와 표 재생성

- [Kubernetes CRI](https://kubernetes.io/docs/concepts/containers/cri/)
- [고정한 CRI 스키마](https://raw.githubusercontent.com/kubernetes/cri-api/v0.34.0/pkg/apis/runtime/v1/api.proto)
- [gRPC HTTP/2 규약](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)
- [RFC 7541 HPACK](https://www.rfc-editor.org/rfc/rfc7541)
- [Linux Netlink](https://docs.kernel.org/userspace-api/netlink/intro.html)
- [Linux Packet MMAP](https://docs.kernel.org/networking/packet_mmap.html)
- [Linux v6.8 패킷 UAPI](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/if_packet.h)

scripts/build_protocol_tables.py는 RFC 7541 텍스트 파일, api.proto 파일, 출력 디렉터리의 세 인자를 받습니다. hpack_tables.json과 cri_schema.json에 원본 해시를 저장합니다. 분석 실행 중 인터넷에 접속하거나 스키마를 갱신하지 않습니다. 표와 스키마의 권리 고지는 THIRD_PARTY_PROTOCOLS.txt를 참고합니다.

scripts/build_netlink_tables.py는 Linux 6.8 소스 디렉터리와 출력 JSON 경로를 받습니다. 표 생성 때만 PyYAML과 소스 트리의 YNL 로더를 사용하며, 분석 시에는 표준 라이브러리만 필요합니다. 출처별 SHA-256을 netlink_schema.json에 기록합니다. [배포판과 빌드별 조사 결과](network_compatibility.md)에 현재 호환성 분기와 실덤프 검증 공백을 정리했습니다.
