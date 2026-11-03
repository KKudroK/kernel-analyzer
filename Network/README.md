# KernelDump Network Evidence

KernelDump 수집본의 네트워크 증거를 분석하는 단일 Python 파일입니다. 소켓과 커널 버퍼 추적, 문자열 복원, 조건부 TLS 인증 복호화, 결과 저장과 일반 텍스트 출력을 network_evidence.py 하나에 포함합니다.

Python 표준 라이브러리만 사용합니다. Volatility, cryptography, pip 설치, 외부 실행 프로그램 호출이 필요하지 않습니다. 다른 프로젝트 소스 없이 이 파일만 옮겨 실행할 수 있습니다. 색상, 박스와 HTML 화면도 없습니다. 덤프 수집은 별도의 KernelDump 수집기가 담당합니다.

## 설치와 입력

Python 3.10 이상이 필요합니다. Python 3.12.14에서 검증했습니다. 패키지 설치 없이 network_evidence.py가 있는 폴더에서 실행합니다.

새 분석에는 KernelDump schema 2 수집 폴더와 대상 커널 빌드에 정확히 맞는 로컬 ISF 파일 또는 디렉터리가 필요합니다. 분석 중 심볼을 다운로드하지 않습니다.

    capture/
        memory.lime
        manifest.json
        ranges.jsonl

manifest에 기록된 memory.lime.partial도 해시와 원장이 일치하면 처리합니다. 주소 변환 범위는 Linux x86-64의 4단계 페이지 테이블이며 4 KiB, 2 MiB, 1 GiB 매핑을 해석합니다. 커널 버전 문자열만 같고 빌드가 다른 심볼은 사용할 수 없습니다.

자체 주소 변환기를 초기화하려면 manifest.source.symbols의 linux_banner와 init_task 주소, manifest.source.page_offset_base 값이 필요합니다. ISF의 init_top_pgt, init_level4_pgt 또는 swapper_pg_dir 심볼과 초기 커널 이미지 및 페이지 테이블도 덤프에 남아 있어야 합니다. 해당 근거가 없거나 여러 후보가 검증되면 추측하지 않고 중단합니다. 기존 Volatility 자동 탐색이 지원하던 모든 입력을 대체하는 범용 분석기는 아닙니다.

초기화 시 수집된 물리 범위에서 커널 배너를 찾아 페이지 테이블 후보를 검증합니다. 이 단계의 배너 탐색은 별도 TLS 후보 스캔 한도와 구분됩니다.

## 실행

Windows PowerShell 예시입니다. 자신의 수집본과 ISF 경로로 바꿉니다.

    python .\network_evidence.py --case C:\evidence\capture --symbols C:\evidence\isf.json --output C:\analysis\network-001

Linux 분석 호스트 예시입니다.

    python3 ./network_evidence.py --case /evidence/capture --symbols /evidence/isf.json --output /analysis/network-001

--output은 아직 존재하지 않는 새 폴더여야 합니다. PID 없이 도달 가능한 프로세스 리더를 탐색합니다. 선택적으로 --pid 1234를 추가하거나 여러 번 지정해 호스트 PID로 범위를 줄일 수 있습니다.

저장된 결과를 다시 조회할 때는 --show를 사용합니다. 덤프를 다시 분석하지 않습니다.

    python .\network_evidence.py --show C:\analysis\network-001
    python .\network_evidence.py --show C:\analysis\network-001 --detail decrypted-1 --strings
    python .\network_evidence.py --show C:\analysis\network-001 --kind plaintext --limit 0 --body-lines 0

decrypted-1은 예시 ID입니다. 실제 결과에 있는 ID를 지정합니다. hello가 복원되었다면 --strings는 hello를 그대로 표시합니다. JSON을 다시 꾸미거나 값을 바꾸지 않습니다.

| 옵션 | 의미 |
|---|---|
| --strings | 평문 또는 인증 복호화 항목의 전체 문자열 출력 |
| --detail ID | 항목 하나 선택 |
| --kind all/decrypted/plaintext/ciphertext | 전체, 복호화 성공, 평문 후보, 미복호화 TLS 후보 선택 |
| --limit N | 항목 수 제한. 기본 5개, 0이면 전체 |
| --body-lines N | 일반 출력의 본문 줄 수. 기본 12줄, 0이면 전체 |
| --search TEXT | 주소, PID, 헤더와 저장된 미리보기 검색. 전체 원본 검색은 아님 |
| --encoding NAME | 자동 판정 대신 인코딩 지정. 지원 목록은 --help 참고 |
| --text-max-bytes N | 항목별 원본 문자열 읽기 한도. 기본 16 MiB |
| --evidence | SHA256과 덤프 출처 추가 표시 |
| --no-carve | 원시 물리 메모리의 TLS 후보 스캔 생략 |

표시할 파일의 크기와 SHA256을 검증한 뒤 내용을 읽습니다. --strings는 줄 수 제한을 받지 않지만 항목 수와 바이트 한도는 적용됩니다. 여러 항목을 선택하면 ID 구분선을 넣습니다. 문자열 외 검증 정보는 표준 오류로 출력합니다.

화면에서는 CRLF를 LF로 표시하고 마지막 줄바꿈을 보완하며 터미널 제어 문자를 이스케이프합니다. 정확한 원본 바이트는 저장된 원본 파일로 확인합니다. ASCII처럼 여러 인코딩과 호환되는 경우 원래 인코딩을 확정하지 않습니다.

## 한 파일 안의 로직

    수집본과 해시 검증
        -> ISF를 이용한 커널 주소와 구조 해석
        -> task -> files -> FD -> file -> socket -> sock
        -> 커널 큐 -> sk_buff -> 선형 데이터와 페이지 조각
        -> 원본 바이트와 평문 후보 보존
        -> kTLS 키와 TLS 레코드가 있으면 AES-GCM 인증 복호화
        -> 확인된 연속 구간과 HTTP/1 내용 해석
        -> 근거 JSON과 일반 텍스트 출력

| 함수 또는 클래스 | 역할 |
|---|---|
| DumpCase | 수집 범위, 원장과 원본 해시 검증 |
| X64Memory, find_kernel_roots | 페이지 테이블 후보 검증과 가상주소의 물리주소 변환 |
| ISFTypes, KernelObject, LinuxBackend | JSON ISF의 구조체, 익명 공용체와 비트 필드 해석 |
| list_process_fds, inspect_socket | FD, 소켓과 큐 참조 추적 |
| Inspector, FragmentInspector | 선형 skb, 페이지 조각과 frag_list 복구 |
| decode_text, read_recovered_text | 인코딩 판정, 복구 파일의 경로와 해시 검증 |
| TLSInspector, decrypt_record, TLSRecovery | kTLS 키와 암호화 상태 추적, TLS 후보 관리와 인증 복호화 |
| AESGCM | 자체 AES 키 확장, 블록 연산, GHASH, 인증 태그 검증과 CTR 복호화 |
| application_runs, http_messages | 연속 레코드 결합과 HTTP/1 복구 범위 해석 |
| analyze_network, build_evidence | 전체 분석과 결과 구성 |
| render_plain_report, main | 일반 텍스트 출력과 유일한 CLI 진입점 |

복호화는 TLS 1.2 소프트웨어 kTLS 송신 AES-128-GCM과 AES-256-GCM을 지원합니다. 같은 덤프에서 대응하는 키, salt, IV와 순서 상태를 확보하고 온전한 레코드의 AES-GCM 인증 태그를 검증해야 성공으로 기록합니다. 키 원문은 보고서에 별도 필드로 내보내지 않습니다.

AES 블록 연산과 GCM 인증 처리는 각각 [NIST FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)를 기준으로 구현했습니다. TLS에 필요한 12바이트 nonce와 16바이트 태그만 지원하며 인증에 실패하면 평문을 생성하지 않습니다. 순수 Python 구현은 오프라인 증거 검증용이며 상수 시간 실행이나 실시간 TLS 라이브러리 용도로 검증하지 않았습니다.

외부 키 로그나 기대 평문을 입력하지 않습니다. 수집되지 않은 구간을 0으로 채우거나 순서 공백을 건너뛰어 붙이지 않습니다. 물리 범위 경계를 넘는 레코드는 실제 물리주소가 연속인 경우에만 결합합니다.

## 저장 결과와 종료 코드

| 파일 또는 폴더 | 내용 |
|---|---|
| evidence.json | 전체 증거, 복호화 결과, 출처와 실행 소스 해시 |
| report.json, summary.json, processes/ | 소켓과 FD 분석 근거, 부분 해석 상태 |
| output.txt | 선택한 일반 텍스트 출력의 UTF-8 사본 |
| payloads/, streams/ | 소켓 버퍼와 연속 TCP 수신 구간의 원본 |
| tls/record-*.tls, tls/record-*.plain | 인증한 암호문 레코드와 대응 평문 |
| tls/candidate-*.bin | 아직 인증하지 못한 TLS 형식 후보 |
| readable/ | 복구 항목의 원본 .bin과 변환한 UTF-8 텍스트 |

종료 코드 0은 구현 범위의 검사 완료, 2는 부분 해석, 1은 실행 오류입니다. 인자 오류도 argparse 규칙상 2일 수 있습니다. 부분 해석이어도 확인된 결과는 저장합니다. --show 성공은 0이며 원래 분석의 완전성을 보증하지 않습니다.

기본 한도는 버퍼당 16 MiB, 버퍼 합계 256 MiB, 버퍼 65,536개, 원시 TLS 스캔 4 GiB입니다. 제한 도달 여부를 결과와 함께 확인합니다.

## 검증과 한계

2026-11-03 기존 복구 및 출력 회귀 테스트 38개와 자체 주소 변환, 구조체 해석, 암호 연산 및 실행 격리 테스트 31개가 통과했습니다. 파일 하나를 빈 폴더에 복사한 뒤 외부 패키지를 불러오지 않는 Python 격리 모드로 조회와 원문 출력을 검증했습니다.

    python -I -S network_evidence.py --show C:\analysis\network-001 --detail decrypted-1 --strings

-I는 환경 변수와 사용자 패키지 경로 등의 영향을 배제하고 -S는 site 초기화를 생략합니다. 실제 덤프의 새 분석도 이 조건에서 실행했습니다. 소스의 모든 import가 표준 라이브러리인지 별도로 검사했습니다.

실제 KernelDump 수집본도 표준 라이브러리만 사용하는 단일 파일로 다시 분석했습니다. 인증 복호화 레코드 13개, 평문 131,697바이트가 나왔고 외부 라이브러리를 사용하던 결과와 TLS 순서, 암호문 및 평문 해시, 소켓 분석 요약이 일치했습니다. 커널 구조의 부분 해석 상태도 동일하게 남아 있습니다. 검증 요약은 VALIDATION.json에 있습니다. 개발용 테스트와 원본 덤프는 배포에 포함하지 않습니다.

PID 미지정 비교에서도 프로세스 329개, 소켓 파일 후보 977개, IP 소켓 57개의 요약과 소켓 메타데이터가 기존 분석기와 일치했습니다. 이 비교는 TLS 원시 스캔을 끄고 수행했습니다. 별도 암호 연산 대조에서는 AES-128/256 정상 암호문 128개를 모두 복호화하고 태그를 변조한 128개를 모두 거부했습니다.

- 실제 덤프 검증은 AES-128-GCM이며 AES-256-GCM은 알려진 정답 벡터와 인공 TLS 레코드 테스트 범위입니다. 개발 검증에서는 기존 암호 라이브러리로 만든 암호문도 대조하지만 배포 소스는 해당 라이브러리를 사용하지 않습니다.
- 순수 Python 암호 연산은 기존 네이티브 라이브러리보다 느릴 수 있습니다. 5단계 페이지 테이블과 암호화된 메모리의 주소 비트 처리는 지원하지 않습니다.
- 수신을 보류하지 않은 로컬 Kubernetes 실험 결과이며 전체 HTTP 응답 본문 복원은 0개였습니다. 복구한 바이트 수가 완전한 통신 기록을 뜻하지 않습니다.
- 평문 통신도 수집 시점에 필요한 바이트와 참조가 남아 있어야 복원됩니다. 빈 큐와 읽기 실패는 과거 통신의 부재를 뜻하지 않습니다.
- TLS 1.3, kTLS 수신 키, NIC TLS 오프로딩, 사용자 공간 TLS의 임의 키 탐색은 현재 지원하지 않습니다.
- AF_UNIX, netlink, FD 참조가 없는 소켓과 NIC 큐는 기본 탐색 범위 밖입니다. HTTP/2, HTTP/3, chunked 본문 해석과 압축 해제도 미지원입니다.
- PID는 호스트 기준입니다. Pod 소속을 자동 확정하지 않으며, 원시 영역에서 인증한 암호문도 현재 버퍼 소유 관계는 별도 확인이 필요합니다.
- kernel-focused 수집본은 전체 RAM이 아니고 수집도 원자적이지 않습니다. 후보 문자열과 소켓 상태만으로 실제 전송이나 공격을 입증하지 않습니다.

평문 통신의 추가 복구 경로 확대는 추후 작업입니다.
