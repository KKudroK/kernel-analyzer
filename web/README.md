# 로컬 분석 웹

커널 분석 결과를 웹에서 눌러 보며 확인하는 화면입니다. 프로세스, 열린 파일, 네트워크, 현재 커널 호출, 메모리 구간, 파일 복구 내용을 표시합니다. 공격 분석에서는 의심 프로세스를 선택해 변경된 코드와 관련 프로세스, memfd의 함수·명령어·실행 근거를 확인할 수 있습니다. 목록·본문·연결 정보·왼쪽 메뉴의 너비와 아래 패널의 높이를 드래그로 조절할 수 있습니다.

Python 3.12 이상을 사용합니다. 저장소 루트에서 아래 순서로 실행합니다.

```powershell
python -m pip install -r web/requirements_code.txt
Copy-Item web/config.example.json web/config.local.json
```

`web/config.local.json`의 `symbols`에 사용할 ISF 파일 경로를, `kernel_release`에 해당 커널 버전을 적습니다. 웹은 이 ISF를 고정해서 사용하며 다른 커널 버전의 입력은 거부합니다. 상대 경로는 설정 파일이 있는 폴더를 기준으로 계산합니다. `storage_root`는 업로드·결과·검사 기록을 저장할 폴더입니다. 기본값은 저장소의 `outputs/web`입니다.

```powershell
.\web\start_web.ps1
```

브라우저에서 [로컬 분석 화면](http://127.0.0.1:8765)을 엽니다. 실행 정책 때문에 PowerShell 스크립트를 실행할 수 없거나 Linux/macOS를 사용한다면 Python으로 직접 실행할 수 있습니다.

```text
python -X utf8 web/src/web_server.py --config web/config.local.json
```

포트를 바꾸려면 `--port 8766`을 붙이거나 PowerShell 실행 파일에 `-Port 8766`을 지정합니다. 서버는 `127.0.0.1`에서만 연결을 받습니다.

## 입력과 기존 결과

- **PC의 수집 폴더**: `manifest.json`, `ranges.jsonl`, manifest의 `artifact`에 적힌 `memory.lime` 또는 `memory.lime.partial`이 있는 폴더를 지정합니다.
- **파일 선택**: 같은 수집본의 세 파일을 선택합니다. PodDump manifest도 선택할 수 있습니다. PID를 비워 두면 수집 기록에 있는 대상을 사용합니다. 직접 입력하는 PID는 호스트 PID입니다.
- **예제 수집본**: 설정의 `sample_case`에 수집 폴더를 지정하면 활성화됩니다. `sample_pids`로 대상을 지정하고 `sample_target`에 화면에 표시할 이름을 적을 수 있습니다.
- **기존 결과**: `sample_case`와 함께 `baseline_result`에 `python -m kernel_analyzer all`로 만든 결과 폴더를 지정하면 예제 결과를 바로 엽니다. `storage_root/outputs/job_*.json`에 남긴 완료 작업도 다시 불러옵니다.

설정 예제에는 덤프와 분석 결과를 넣지 않았습니다. `config.local.json`, 원본 덤프, ISF, 결과, 설치한 의존 파일은 Git에서 제외됩니다. 큰 입력의 `storage_root`는 여유 공간이 있는 드라이브로 지정하세요. 서버는 사용자가 지정한 원본 수집 폴더를 읽고, 결과는 별도 저장합니다.

## 공격 분석의 범위

공격 분석을 실행하면 저장소 안의 `kernel_analyzer.forensics` 검사(`code`, `memfd`, `isolation`, `process_peek`)와 웹의 코드 분석을 별도로 실행한 Python에서 처리합니다. 외부 `Kernel/tools` 폴더는 필요하지 않습니다. 파일 내용이 바뀌었는지 비교하는 확인값(SHA-256)을 검사 전후에 대조합니다. 검사 코드·ISF·코드 해석기의 확인값이 바뀌면 이전 검사 결과를 재사용하지 않습니다.

코드 변경 후보·익명 실행 매핑, memfd 공유·코드 내용, 프로세스에 분리된 자원(namespace)·자격(cred/cap/seccomp)과 연결된 파일 시스템 참조, 그리고 커널 포인터(`arg_start`, `env_start`, `saved_auxv`, `pt_regs`, 시스템 콜 버퍼)를 따라 확인한 프로세스 내부 정보(실행 경로, 인자, 마스킹된 환경변수, 로더 하이재킹 환경변수, 스레드 명령어·복귀 주소 후보)를 제공합니다. 수집 폴더 옆에 `poddump/` 또는 `core/` 폴더가 있으면 부팅 ID·PID·시작 시각이 일치하는 ELF Core(`PT_LOAD`)에서 미수집 사용자 페이지를 보완해 읽고 출처(`kernel_dump` / `poddump_core`)를 구분해 표시합니다. 관계나 실행 권한만으로 공격·실행 이력을 확정하지 않습니다.

코드 해석에는 `requirements_code.txt`의 Capstone과 pyelftools가 필요합니다 (`web/vendor`에 설치된 패키지도 자동으로 인식하며, 없을 때는 기본 ELF·명령어 해석으로 동작합니다). 폰트와 해당 라이선스는 `src/static/fonts`에 포함되어 있으며 화면은 외부 CDN을 사용하지 않습니다.

## 터미널 복구 화면

왼쪽의 **터미널 복구**에서 프로세스를 고르고 복구를 실행합니다. 현재 수집본에서 선택한 PID만 요청할 수 있습니다. 복구는 별도 Python에서 실행하며 덤프·ISF·분석 코드가 바뀌면 이전 결과를 재사용하지 않습니다. 저장된 결과는 `storage_root/outputs/terminal_recovery/`에 있습니다.

원격 PTY의 출력은 포함된 xterm.js로 표시합니다. 읽기 전용이며 실제 셸에 연결되지 않습니다. 수집된 열·행 수를 유지하고 검색·글자 크기·크게 보기·글자 복사·바이트 순서 이동을 제공합니다. 순서 이동에 실제 시각을 붙이지 않습니다. 중간이 빠졌으면 연속 구간을 따로 선택합니다. 입력·echo 내부 기록·쓰기 작업 공간·전달 버퍼·파이프 조각과 전체 할당 영역은 출처 선택에서 확인합니다.

호스트 콘솔은 글자 칸과 색상, 수집된 경우 원래 글꼴 그림을 표시합니다. 글꼴이 없으면 대체 표시입니다. PTY 앞부분이 덮어써졌거나 이전 화면 상태가 없으면 빈 화면에서 남은 출력만 재생한 결과입니다. 화면에 보이는 글자와 명령 실행·통신 전달 성공을 구분해야 합니다.

xterm.js 6.0.0과 search addon 0.16.0의 파일·MIT 라이선스·확인값은 `src/static/vendor/xterm/`에 있습니다. 외부 CDN은 사용하지 않으며 출력 바이트의 클립보드 변경 명령과 링크 처리를 막습니다. 분석 명령에서 생긴 `.bin`·`.txt`·JSON은 결과 폴더에 직접 저장되므로 브라우저 다운로드 없이 사용할 수 있습니다.

## 파일 위치

- `src/web_server.py`: 입력·분석 실행·조회 API
- `src/result_model.py`: 분석 결과를 화면 데이터로 연결
- `src/forensic_service.py`, `src/attack_service.py`: 검사 실행과 결과 재사용
- `src/terminal_service.py`, `src/static/terminal_panel.js`: 터미널 복구 실행과 표시
- `src/attack_context.py`, `src/memfd_code.py`: 프로세스 메모리 참조·memfd 코드와 현재 실행 문맥 연결
- `src/attack_model.py`, `src/memfd_findings.py`: 관측 근거로 프로세스별 조사 항목 구성
- `src/static`: 화면·스타일·폰트
- `../kernel_analyzer/forensics`: 코드 변경·memfd 공유·격리 상태·비런타임 프로세스 내부 확인 검사
