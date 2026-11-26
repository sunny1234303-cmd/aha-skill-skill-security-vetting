# 외부 스킬 설치 전 보안 점검 (skill-security-vetting)

깃허브에서 받은 Claude 스킬·플러그인·MCP 서버를 **설치하기 전에**, 개발자들이 남의 저장소를 포크·클론할 때 보는 보안 항목을 **실행 없이 읽기만 해서** 점검하는 Claude Code 스킬입니다. 결과를 🔴 설치 비권장 / 🟡 조건부 / 🟢 통과로 보고하고, 승인한 경우에만 **점검한 바로 그 사본**을 설치합니다.

설치 뒤에도 감시 훅이 지킵니다. 새 세션을 열 때마다 "이 세션에서 보안 스킬을 유지할까요?"를 한 번 물어요(오토 모드여도). 유지하면 아래처럼 작동하고, "이 세션만 끄기"를 고르면 그 세션 동안은 막지 않아요(다음 세션에서 다시 물음, 끄기는 세션 시작 10분 안에만).
- **점검하는 동안 (점검 모드)**: 받은 코드가 컴퓨터에 있는 동안에는 그 세션을 '허용 목록' 방식으로 바꿔요. 출처 조회·격리 다운로드·스캐너·받은 파일 읽기만 통과하고, 받은 코드 실행(`python`·`node`·`sh`·`npm install` 등)·점검 폴더 밖 쓰기·그 밖의 모든 명령은 오토 모드와 상관없이 막아요. 받은 파일 속 숨은 지시에 Claude가 속더라도 실행 자체가 막혀요. 설치가 끝나거나, 설치하지 않기로 하고 받은 코드를 지우거나, 2시간이 지나면 꺼지고 다른 세션·평소 작업에는 영향이 없어요
- **평소 작업 중 (실시간)**: 확실한 악성(스킬 폴더에 외부 코드 바로 받기, 다운로드 후 바로 실행, SSH 키·키체인·쿠키 접근, 웹훅 전송, 리버스 셸 등)만 자동 차단하고 나머지는 기록만 해서 오토 모드를 끊지 않아요. 승인창은 감시 기준선 갱신·외부 스킬 설치 때만 떠요. `claude plugin install`·`claude mcp add`·`npx skills add` 같은 설치 명령은 점검 기록이 있는 출처만 통과하고, 없으면 막고 점검부터 하게 해요. 모든 저장소에서 명령이 실행되게 만드는 git 전역 설정 변경(`core.hooksPath`·`credential.helper`·`safe.directory` 등)도 막아요
- **세션 시작 때**: 스킬·플러그인·훅·MCP 설정이 지난번 승인 상태와 달라졌으면 알림 + 자동 스캔

## 이렇게 써요
- "이 스킬 설치해줘 https://github.com/…"
- "이 깃허브 스킬 안전한지 봐줘", "이 MCP 서버 깔아도 돼?"

## 설치
요구 사항: macOS 또는 Linux, `python3` 3.8+(표준 라이브러리만), `git`, `gh`(GitHub CLI, 출처 조회용). 유료 도구·API는 쓰지 않습니다.

### 방법 A — 플러그인 (권장)
Claude Code 채팅창에 두 줄을 입력하세요. 스킬과 감시 훅 3개가 한 번에 등록돼요(`settings.json`을 손댈 필요 없음).
```
/plugin marketplace add sunny1234303-cmd/aha-skill-skill-security-vetting
/plugin install skill-security-vetting@aha-skill-security
```
1. Claude Code를 다시 시작하면 첫 세션에 "기준선이 없습니다" 알림이 떠요. 지금 설치된 스킬·플러그인이 정상인지 확인하고, 알림에 나온 `baseline-init` 명령을 한 번 실행하세요.
2. 기록(기준선·판정·설치 기록)은 `~/.claude/skill-security-vetting-state/`에 쌓여요. 플러그인을 업데이트해도 지워지지 않아요.
3. 끄려면 `/plugin`에서 비활성화하세요.

이 스킬의 원칙대로, 설치 전에 이 저장소의 `hooks/hooks.json`과 `skills/skill-security-vetting/hooks/guard.py`를 먼저 읽어 보시길 권해요.

### 방법 B — 스킬 폴더에 직접 넣기
임시 폴더에 받아 내용을 확인한 뒤 `skills/skill-security-vetting/` 폴더를 `~/.claude/skills/`로 복사하고, 훅은 `references/setup-and-hooks.md`의 "방법 B" 절대로 `~/.claude/settings.json`에 직접 등록해요. (이 스킬의 감시 훅은 스킬 폴더에 바로 `git clone`하는 것을 막기 때문에, 업데이트할 때도 같은 방식으로 합니다)
```bash
git clone https://github.com/sunny1234303-cmd/aha-skill-skill-security-vetting.git /tmp/skill-security-vetting
cp -R /tmp/skill-security-vetting/skills/skill-security-vetting ~/.claude/skills/
```
**A와 B를 같이 쓰지 마세요** — 훅이 두 번씩 돌아요. 훅 없이 점검 절차만 쓰고 싶으면 B에서 훅 등록을 건너뛰면 됩니다.

## 들어 있는 것
| 파일 | 하는 일 |
|---|---|
| `.claude-plugin/plugin.json` · `marketplace.json` | 플러그인 정보와 마켓플레이스(이 저장소 하나가 마켓플레이스이자 플러그인) |
| `hooks/hooks.json` | 플러그인으로 설치할 때 등록되는 훅 3개(UserPromptSubmit·PreToolUse·SessionStart) |
| `skills/skill-security-vetting/SKILL.md` | 원칙과 6단계 순서(출처 → 격리 다운로드 → 정적 스캔 → 직접 읽기 → 보고 → 승인 후 설치), 단계마다 읽을 파일 안내 — 스킬이 불릴 때 이것만 먼저 읽혀 토큰을 아껴요 |
| `…/references/` | 단계별 상세 절차(1~3단계 · 4단계 직접 읽기와 판정 · 5~6단계 보고와 설치 · 처음 설치와 훅·한계) — 해당 단계에서만 읽어요 |
| `…/scripts/scan.py` | 정적 스캔 — 원격 즉시 실행, 유출 경로, 지속성, 프롬프트 인젝션, 숨은 유니코드, 자동 실행 파일, 의존성 등 |
| `…/scripts/save_verdicts.py` | 판정 기록 — 최종판정을 항목 판정으로 검산하고, 기록 속 키·토큰은 가려서 저장 |
| `…/scripts/install_verified.py` | 점검 때 기록한 파일 해시와 같은 사본만 설치(덮어쓰기 안 함, 실행 권한 제거) |
| `…/hooks/guard.py` | 요청 단계 안내·실시간 감시·점검 모드(`vet-start`·`vet-end`)·세션 시작 무결성 검사·`baseline-init`·`accept`·`status`·`where`(기록 위치 확인) |
| `…/installed-log.md` | 설치 기록(빈 양식, 방법 B용 — 플러그인은 기록 폴더에 따로 생겨요) |

기록 폴더(기준선·대기 결과·감시 기록)는 각자 컴퓨터에서 처음 실행할 때 새로 생기는 개인 기록이라 저장소에 넣지 않습니다.

## 알아 둘 한계
- 정적 점검이라 실행해야만 드러나는 동작은 못 볼 수 있어요. 그래서 4단계에서 Claude가 파일을 직접 끝까지 읽습니다.
- 평소 모드는 "나쁜 것 목록" 방식이라 base64·변수 쪼개기·스크립트 파일 안에 숨긴 명령은 실시간으로 못 잡아요. 그래서 외부 코드는 이 스킬의 점검 모드 안에서만 다룹니다.
- 점검 모드도 운영체제 샌드박스는 아니에요. 허용한 이 스킬의 스크립트는 그대로 실행되고, WebFetch처럼 감시 대상이 아닌 도구는 막지 않아요.
- 파이썬 스크립트 *안에서* 쓰는 파일처럼 명령 문자열에 드러나지 않는 쓰기는 실시간으로 못 잡고, 다음 세션 시작 때 잡습니다.
- 훅이 오류로 멈추면 작업을 막지 않고 통과시킵니다. Claude 밖 터미널에서 한 일은 다음 세션 시작 때 감지합니다.
- 이 스킬 자신을 스캔하면 패턴 목록 때문에 위험 항목이 많이 나오는 게 정상입니다.
