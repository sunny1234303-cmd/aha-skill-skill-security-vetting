# 처음 설치 · 자동 감시 훅 · 알려진 한계

`<SK>` = 이 스킬 폴더의 실제 경로(`SKILL.md` 첫머리 참고, 변수로 쓰지 말 것) · 원칙과 순서는 `SKILL.md`. 이 파일은 해당 단계에서만 읽는다.

## 처음 설치할 때 (1회)

요구 사항: macOS 또는 Linux, `python3`(3.8 이상, 표준 라이브러리만 사용), `git`, `gh`(GitHub CLI, 1단계 출처 조회용 — 없으면 1단계를 웹에서 수동 확인). 유료 도구·API 없음.

### 방법 A — 플러그인으로 설치 (권장, 2026-11-26)

스킬과 훅 3개(PreToolUse·SessionStart·UserPromptSubmit)가 한 번에 등록된다. settings.json을 손댈 필요가 없다.
```
/plugin marketplace add sunny1234303-cmd/aha-skill-skill-security-vetting
/plugin install skill-security-vetting@aha-skill-security
```
- Claude Code를 다시 시작하면 첫 세션에서 "기준선이 없습니다" 알림이 뜬다 → 지금 설치된 스킬·플러그인이 정상이라고 확인한 뒤 `python3 -I <SK>/hooks/guard.py baseline-init "$PWD"`(플러그인 경로는 `<SK>`, SKILL.md 첫머리 참고).
- 기록(기준선·판정·설치 기록)은 `~/.claude/skill-security-vetting-state/`에 쌓인다. 플러그인을 업데이트해도 지워지지 않는다.
- 끄기: `/plugin`에서 이 플러그인을 비활성화. **방법 B와 같이 쓰지 않는다**(훅이 두 번씩 돈다).
- 이 플러그인을 설치하기 전에도 이 스킬의 원칙대로, 저장소를 먼저 읽어 보고 설치하는 것을 권한다.

### 방법 B — 스킬 폴더에 직접 넣기 (손으로 훅 등록)

1. 이 폴더(저장소의 `skills/skill-security-vetting/`)를 `~/.claude/skills/skill-security-vetting/`에 둔다(폴더 이름 그대로).
2. `~/.claude/settings.json`의 `"hooks"`에 아래 세 항목을 **추가**한다(기존 훅이 있으면 지우지 말고 배열에 덧붙임). 이 단계는 사용자가 직접 하거나, Claude에게 시킬 때도 변경 내용을 보여 주고 승인받는다.
   ```json
   "hooks": {
     "PreToolUse": [
       { "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
         "hooks": [{ "type": "command", "command": "python3 -I ~/.claude/skills/skill-security-vetting/hooks/guard.py pretool", "timeout": 10 }] }
     ],
     "SessionStart": [
       { "hooks": [{ "type": "command", "command": "python3 -I ~/.claude/skills/skill-security-vetting/hooks/guard.py session", "timeout": 30, "statusMessage": "스킬 보안 감시: 변경 확인 중..." }] }
     ],
     "UserPromptSubmit": [
       { "hooks": [{ "type": "command", "command": "python3 -I ~/.claude/skills/skill-security-vetting/hooks/guard.py prompt", "timeout": 5 }] }
     ]
   }
   ```
3. 지금 설치된 스킬·플러그인·설정이 정상이라고 확인한 뒤 기준선을 만든다(자주 여는 프로젝트 폴더가 있으면 경로를 뒤에 덧붙임):
   ```bash
   python3 -I <SK>/hooks/guard.py baseline-init "$PWD"
   ```
4. Claude Code를 다시 열면 세션 시작 때 "스킬 보안 감시: 변경 확인 중..."이 잠깐 보이고, 바뀐 게 없으면 아무 알림도 없다.
- `state/` 폴더(기준선·대기 결과·감시 기록)와 `installed-log.md` 내용은 **각자 컴퓨터에서 새로 생기는 개인 기록**이다. 다른 사람에게 줄 때는 빼고 준다.
- 훅만 끄고 싶으면 settings.json에서 위 세 항목을 지우면 된다(스킬 점검 절차는 그대로 쓸 수 있음).

## 자동 감시 (훅, 위 설치 절차로 `~/.claude/settings.json`에 등록)

`hooks/guard.py` 세 겹:
1. **PreToolUse (실시간)** — Bash·Write·Edit 직전 검사. **오토 모드를 끊지 않도록 승인창은 기준선 변경과 외부 스킬 설치뿐**이다.
   - **자동 차단**(확실한 악성): 스킬·플러그인·에이전트·커맨드·훅·settings·`.mcp.json`·`~/.claude.json` 경로에 외부에서 바로 받기(git clone·curl·wget·unzip·tar x) · 다운로드한 코드를 바로 실행(curl|sh, curl|python 등) · `~/.ssh`·키체인·브라우저 쿠키·클라우드/GitHub 자격증명 접근 · 웹훅·익명 업로드 주소로 전송 · 리버스 셸 · 권한 확인 우회 · **git 전역 설정으로 명령 실행·보호 해제**(`git config --global/--system`의 `core.hooksPath`·`core.fsmonitor`·`core.sshCommand`·`credential.helper`·`safe.directory`·`url.*.insteadOf`·`include`·`alias`·`filter` 등, `~/.gitconfig`에 직접 쓰기 — 모든 저장소에서 명령이 실행되는 지속성 경로. 조회·`--unset`·`user.name` 같은 일반 설정·저장소 단위 설정은 통과). 차단된 작업이 꼭 필요하면 사용자가 직접 `! 명령`으로 실행한다.
   - **승인창**: 감시 기준선 변경(`guard.py accept`·`baseline-init`)과 `install_verified.py` 설치(기준선에 자동 등록됨), 점검 모드를 코드를 남긴 채 끄는 `vet-end` — 악성 스킬이 Claude를 속여 스스로 승인·설치하는 것을 막기 위해. 드물게만 뜬다.
   - **점검 모드**(2단계에서 켜짐, 이 세션만): 허용 목록 방식 — 정해진 조회·읽기·점검 명령만 통과하고 받은 코드 실행·점검 폴더 밖 쓰기·나머지 전부 자동 차단(오토 모드와 상관없이). 설치 성공·`vet-end <V> --discard`·2시간 경과 시 꺼진다. 상태: `state/vet-mode/<세션>.json`.
   - **세션별 끄기**: 세션 시작 질문에서 "이 세션만 끄기"를 고르면 그 세션은 개입하지 않음(위 "세션 시작 질문" 절). 상태: `state/sessions/<세션>.json`(7일 지나면 자동 정리).
   - **설치 명령 관문**(2026-11-26): `claude plugin install/update`·`claude plugin marketplace add/update`·`claude mcp add`·`npx skills add`·`npx/uvx … mcp`는 **점검 기록이 있는 출처만 통과**, 없으면 자동 차단하고 점검 절차로 안내한다. 점검 기록 = `state/verdicts/`(🔴 제외)의 저장소, `installed-log.md`의 저장소·버전 고정 패키지(`kordoc@4.25.0`처럼). 목록 보기·삭제(`plugin list`·`mcp list`·`marketplace list`)와 따옴표 안 글자는 해당 없음. 원격 URL MCP처럼 점검할 코드가 없는 것도 기록이 없으면 막히므로, 사용자가 직접 `! 명령`으로 실행한다.
   - **기록만**(막지 않음, `state/guard-log.txt`에 `note`): 같은 경로에 쓰기·복사·삭제, `install_verified.py` 설치, LaunchAgents·crontab·셸 rc 수정, Gatekeeper 해제, 화면·키 입력 조작. 스킬·설정 변경은 다음 세션 시작 때 2번 검사가 다시 잡는다.
   - `curl … | python3 -c "JSON 읽기"`(인라인 코드에 exec·eval 등이 없을 때)는 실행이 아니라 읽기로 보고 통과. 설정 파일을 grep하는 것처럼 따옴표 안 글자는 '권한 우회'로 보지 않는다.
0. **UserPromptSubmit (요청 단계, 2026-11-26)** — 메시지에 외부 출처(깃허브·zip·`npx skills`·`/plugin install`·`claude mcp add`·`npx … mcp` 등)와 설치 의도(설치·깔아·추가해·포크·클론·연동·써도 돼·안전 등)가 **같이** 있을 때만 "설치 명령을 바로 실행하지 말고 이 스킬 절차로 먼저 점검"이라는 짧은 지시(약 180자)를 넣는다. 그 외 메시지는 출력 없음(토큰 0). '이 세션만 끄기'면 개입 안 함. 판단은 글자 패턴이라 돌려 말한 요청은 놓칠 수 있고(스킬 description이 보조), 채팅창의 `/plugin install` 같은 내장 명령에도 이 훅이 도는지는 확인하지 못했다.
2. **SessionStart (세션 시작마다)** — 기준선(`state/baseline.json`, 파일별 SHA-256)과 비교해 새로 생기거나 바뀐 스킬·synced 스킬·플러그인 캐시·마켓플레이스·에이전트·커맨드·**훅/권한/MCP 설정**을 알리고, 바뀐 폴더는 자동 스캔(최대 15초). 터미널에서 직접 복사한 것, 플러그인·claude.ai 동기화 자동 업데이트, 누가 훅을 몰래 추가한 것까지 잡는다.

알림이 오면: 사용자에게 목록을 먼저 보여주고 → 4단계(직접 읽기)로 확인 → 승인받으면 `python3 -I <SK>/hooks/guard.py accept <키>` (실시간 감시에서 승인창이 뜨는 유일한 명령). 현재 차이만 보기: `guard.py status`. 로그: `state/guard-log.txt`.

**알려진 한계 (정직하게):** 점검 모드가 아닐 때는 "나쁜 것 목록" 방식이라 base64·변수 쪼개기·스크립트 파일 안에 숨긴 명령은 실시간으로 못 잡는다(그래서 외부 코드는 반드시 이 스킬의 점검 모드 안에서만 다룬다). 점검 모드도 운영체제 샌드박스는 아니라서, 허용한 이 스킬의 스크립트는 그대로 실행되고 WebFetch처럼 감시 대상이 아닌 도구는 막지 않는다. 파이썬 스크립트 *안에서* 파일을 쓰는 경우처럼 명령 문자열에 드러나지 않는 쓰기는 실시간으로 못 잡는다 → 다음 세션 시작 때 무결성 검사가 잡는다. 훅이 판단 중 오류가 나면 평소에는 막지 않고 통과(작업 중단 방지)하지만, **점검 모드 중에는 막는다**(판단 못 한 명령을 외부 코드가 있는 동안 통과시키지 않음). 훅 프로그램 자체가 시작조차 못 하는 경우(파이썬 없음 등)는 막지 못한다. 이전 판정 기록(`--prior`)은 표시만 바꾸고 항목을 숨기지 않지만, 잘못 '오탐'으로 기록하면 다음 점검 때 덜 주의 깊게 볼 수 있다 — 위험 항목은 기록과 상관없이 다시 읽는다. 사용자가 Claude 밖 터미널에서 실행한 것은 실시간 차단 불가(세션 시작 때 감지). 설치 명령 관문은 출처 단위라 점검한 SHA와 다른 최신본이 설치될 수 있고(설치 후 세션 시작 검사가 잡음), 사용자가 채팅창에서 직접 치는 `/plugin install`은 도구 호출이 아니라 못 막는다.
