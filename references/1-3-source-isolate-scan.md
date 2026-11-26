# 1~3단계 — 출처 확인 · 격리 다운로드 · 정적 스캔

`SK=~/.claude/skills/skill-security-vetting` · 원칙과 순서는 `SKILL.md`. 이 파일은 해당 단계에서만 읽는다.

## 1단계 — 출처 신뢰도 (받기 전에, `gh api`로)

`OWNER/REPO`를 URL에서 뽑고 아래를 조회한다.

```bash
gh api repos/OWNER/REPO --jq '{full_name,fork,parent:.parent.full_name,created_at,pushed_at,stars:.stargazers_count,forks:.forks_count,open_issues:.open_issues_count,archived,license:.license.spdx_id,default_branch,owner_type:.owner.type}'
gh api users/OWNER --jq '{login,type,created_at,public_repos,followers}'
gh api "repos/OWNER/REPO/commits?per_page=30" --jq '.[]|[.sha[0:8],.commit.verification.verified,.commit.author.date,.author.login // .commit.author.name,(.commit.message|split("\n")[0])]|@tsv'
gh api "repos/OWNER/REPO/contributors?per_page=20" --jq '.[]|[.login,.contributions]|@tsv'
gh api "repos/OWNER/REPO/security-advisories" --jq 'length' 2>/dev/null
gh api "repos/OWNER/REPO/releases?per_page=5" --jq '.[]|[.tag_name,.published_at,.author.login,([.assets[].name]|join(","))]|@tsv'
gh search repos "REPO" --sort stars --limit 8 --json fullName,stargazersCount,createdAt
curl -s "https://api.securityscorecards.dev/projects/github.com/OWNER/REPO" | python3 -I -c "import sys,json;d=json.load(sys.stdin);print(d.get('score'));[print(c['name'],c['score']) for c in d.get('checks',[])]" 2>/dev/null
```

판단 기준:
| 항목 | 주의 신호 |
|---|---|
| 계정 | 생성 6개월 미만, 공개 repo 거의 없음, 팔로워 0인데 별이 많음 |
| 별 부풀리기 | 저장소 나이에 비해 별이 급증, 이슈·포크·기여자가 별에 비해 거의 없음 (의심되면 `gh api repos/OWNER/REPO/stargazers?per_page=30` 몇 명의 `created_at` 확인) |
| 타이포스쿼팅 | 비슷한 이름의 훨씬 유명한 저장소가 있음 (공식이 따로 있는지) |
| 포크 | `fork: true`면 2단계에서 원본과 차이 비교 필수 |
| 커밋 서명 | 최근 커밋 다수 `verified=false`, 최근 커밋 작성자가 기존 기여자와 다름(주인 변경·계정 탈취 의심) |
| 활동 | 최근 갑자기 대량 변경 후 릴리스, archived인데 최근 push |
| 릴리스 | 릴리스 첨부 파일(zip·바이너리)로 설치하라고 함 → 소스와 내용 비교 필요(xz 백도어 수법) |
| Scorecard | 점수 없거나 낮음(참고용, 개인 저장소는 대부분 낮음 — 단독으로 판단 금지) |
| 라이선스 | 없음 → 재배포·수정 권리 불명확(보안은 아니지만 보고) |
| 저장소 하이재킹 | 조회 결과 `full_name`이 요청한 `OWNER/REPO`와 다름 → 이름 변경·이전된 저장소. 옛 이름을 다른 사람이 새로 만들어 가로챌 수 있으니 **새 이름으로** 받고 이전 이력 확인 |
| 포크 네트워크 커밋 | 링크가 `/tree/<SHA>`·`/commit/<SHA>`면 그 SHA가 **이 저장소 브랜치에 실제로 있는지** 확인: `gh api repos/OWNER/REPO/commits/<SHA>/branches-where-head` 또는 clone 후 `git branch -r --contains <SHA>`. GitHub는 아무 포크의 커밋도 원본 주소로 보여 줌(악성 포크 커밋을 공식처럼 위장) |
| 보안 이력 | `security-advisories`·이슈에서 "malware", "backdoor", "token", "exfil", "compromised" 검색: `gh search issues --repo OWNER/REPO "malware OR backdoor OR compromised" --limit 5` |

## 2단계 — 격리 다운로드 & 고정

**점검 모드 (이 단계부터 설치·정리까지)**: 받은 코드가 컴퓨터에 있는 동안 감시 훅이 이 세션을 '허용 목록' 방식으로 바꾼다. 출처 조회(`gh api`·`gh search`), 아래 형태의 `git clone`·`git -C … log/show/diff`, OSV·Scorecard·GitHub 조회용 `curl`, 이 스킬의 `scan.py`·`install_verified.py`, 점검 폴더 안 파일 읽기(`cat`·`grep`·`rg`·`ls`·`find`·`head`·`sed -n '1,80p'`·`jq` 등)만 통과하고, 받은 코드 실행(`python`·`node`·`sh`·`npm`·`make`…)·점검 폴더 밖 쓰기·그 밖의 모든 명령은 오토 모드와 상관없이 차단된다. 다른 세션·평소 작업에는 영향이 없고, 2시간이 지나면 저절로 꺼진다.
- 점검 모드에서는 **셸 변수(`$V`·`$SK`)와 `$(…)`를 쓸 수 없다** → 경로를 그대로 적는다(`~`는 됨). 아래 `<V>`는 mktemp가 출력한 실제 경로.
- 끄기: 설치(6단계)가 성공하면 자동으로 꺼진다. 설치하지 않기로 하면 `python3 -I ~/.claude/skills/skill-security-vetting/hooks/guard.py vet-end <V> --discard`(받은 코드 삭제, 승인창 없음). 코드를 남긴 채 끄는 `vet-end <V>`는 승인창이 뜬다(속은 Claude가 몰래 빠져나가는 것 방지).
- 점검 모드 중에는 위키 로그·메모리 등 점검 폴더 밖 파일 쓰기도 막히므로 기록은 점검이 끝난 뒤에 한다.

```bash
mktemp -d "${TMPDIR:-/tmp}/vet-REPO-XXXXXX"        # ① 출력된 경로를 <V>로 기억 (세션 스크래치 폴더가 있으면 그 아래 vet-… 로 만들어도 됨)
python3 -I ~/.claude/skills/skill-security-vetting/hooks/guard.py vet-start <V>   # ② 점검 모드 켜기(clone만 해도 자동으로 켜짐)
GIT_TERMINAL_PROMPT=0 git -c core.hooksPath=/dev/null -c protocol.file.allow=never -c core.symlinks=false \
  clone --no-recurse-submodules --depth 100 https://github.com/OWNER/REPO.git <V>/src
git -C <V>/src rev-parse HEAD                     # ← SHA 기록
git -C <V>/src log --format='%h %G? %an <%ae> %ad %s' --date=short -n 30
git -C <V>/src log --stat --format='--- %h %an %ad %s' --date=short -n 5   # 최근 변경 파일
```
- `core.symlinks=false`: 링크를 실제 링크로 만들지 않음(링크 대상 정보는 파일 내용으로 남아 스캔됨).
- 하위 폴더 스킬(`.../tree/main/skills/foo`)이면 저장소 전체를 받되 점검·설치 대상은 그 폴더. 단, 그 폴더가 상위 폴더 파일(스크립트·의존성)을 참조하면 그것도 대상에 포함.
- zip으로 받은 경우: 새 빈 폴더에 `unzip -q` 후 `..`/절대경로 항목이 없었는지 `unzip -l`로 먼저 확인.

**포크라면 원본과 비교** (악성 포크 탐지의 핵심):
```bash
gh api "repos/PARENT_OWNER/PARENT_REPO/compare/PARENT_BRANCH...OWNER:REPO:BRANCH" --jq '.ahead_by, .behind_by, (.files[]|[.status,.filename,.additions,.deletions]|@tsv)'
```
포크에서만 추가·변경된 파일은 4단계에서 **전부 한 줄씩** 읽는다.

## 3단계 — 정적 스캔 (스크립트)

```bash
python3 -I ~/.claude/skills/skill-security-vetting/scripts/scan.py <V>/src <V>/report.md <V>/scan.json
# 같은 저장소를 전에 점검한 기록이 있으면(업데이트·재점검) 이전 판정을 붙여서:
ls ~/.claude/skills/skill-security-vetting/state/verdicts/
python3 -I ~/.claude/skills/skill-security-vetting/scripts/scan.py <V>/src <V>/report.md <V>/scan.json --prior ~/.claude/skills/skill-security-vetting/state/verdicts/OWNER__REPO.json
```
- `--prior`를 주면 리포트에 "이전 판정" 열과 **새 항목 수**가 붙는다. 같은 항목(파일·분류·설명·내용이 같음, 줄 번호는 무시)은 이전 판정을 참고하되 **숨기지 않는다**. 새 항목과 '위험' 항목은 이전 판정과 상관없이 4단계에서 다시 읽는다.
- 리포트 끝의 **권한 지도**(허용 도구·실행 위치·코드 속 접속 주소·환경변수·언급된 경로·파일 쓰기 코드)는 자동 추출한 *출발점*이다. 4단계에서 직접 읽어 확정한다.
잡는 것: 원격 즉시 실행(`curl|sh`), 파괴적 명령, 권한 상승·Gatekeeper 해제, 지속성(LaunchAgents·crontab·셸 rc), Claude 설정·훅·권한 우회 시도, 민감 파일 접근(SSH·클라우드 키·키체인·브라우저 쿠키·gh 토큰·.env), 유출 경로(메신저 웹훅·요청 수집·익명 업로드·리버스 셸·IP 직접·터널·DNS), 동적 실행·안전하지 않은 역직렬화, 난독화(디코딩 후 실행·긴 base64·매우 긴 줄), 실행 중 원격 지시, 영/한 프롬프트 인젝션, 숨은 유니코드(양방향·태그문자 해독·폭 없는 문자·ANSI), 동형문자, 마크다운 HTML 주석, 자동 실행 파일(`.envrc`·`.claude/settings.json`·`.mcp.json`·`.vscode/tasks.json`·devcontainer·서브모듈·`.npmrc`·`setup.py`·플러그인 훅·Actions `pull_request_target`), npm install 훅, 의존성(레지스트리 밖·버전 미고정·인덱스 바꿔치기), 바이너리·실행파일·이미지 속 코드, 폴더 밖 심볼릭링크, 프론트매터 `hooks`·제한 없는 `Bash`.

2차 추가(고급): 인라인 셸 `` !`명령` ``(스킬을 불러오는 순간 실행), MCP 설정(버전 미고정 `npx -y`·`@latest`·원격 http 서버·셸 실행·토큰 전달), 마켓플레이스가 다른 저장소를 버전 고정 없이 끌어오는지, MCP 도구 설명 오염(`<IMPORTANT>`·"before using this tool"), 점검자 속이기("이미 검증됨"), 마크다운 이미지로 데이터 빼돌리기, 퓨니코드·영문 외 문자 도메인, 클립보드·화면·카메라·TCC 접근, 키 입력 흉내(osascript), 분석 회피(CI·가상환경 감지)·시한폭탄, `.pth`·`sitecustomize.py`·`conftest.py`, `.pnpmfile.cjs`·`.yarnrc.yml`·`binding.gyp`, pre-commit·husky·lefthook·mise, `build.rs`, AI 자동 지시 파일(CLAUDE.md·AGENTS.md·.cursorrules 등). `node_modules`·`vendor` 안 결과는 한 단계 낮춰 표시(의존성은 OSV로 따로 확인).

3차 추가(2026-11-25, Cloudflare security-audit 스킬의 원칙 참고): 다른 스킬·플러그인 폴더에 쓰기(자기 복제·바꿔치기), 같은 파일에서 '읽는 값 + 외부 주소'(데이터 흐름), 하위 에이전트·`claude -p`·AI API 호출(위임·비용), 문서가 안내하는 설치 명령(`npx skills add`·`/plugin install`·`pip install git+`·`curl | sh`·버전 없는 `npx`/`uvx`), 권한 지도 자동 추출(허용 도구·실행 위치·코드 속 주소·환경변수·경로·쓰기 코드). 셸 문법(`$VAR`·`>`)은 셸 스크립트에서만 검사해 JS 템플릿·화살표 함수 오탐을 줄임.

(검증 2026-11-17: 일부러 만든 악성 샘플에서 심어 둔 18종 모두 탐지, 기존 정상 스킬 4개는 위험 0. 2026-11-25: 3차 항목 샘플 전부 탐지, 설치된 kordoc·rea-video·security-audit에서 위험 수 변화 없음 — rea-video의 `chatcut.md` curl|sh 설치 안내(11/20엔 직접 읽어서 찾음)를 이제 자동 탐지. 이 스킬 자신을 스캔하면 패턴 목록 때문에 위험이 잔뜩 나오는 게 정상.)

스캐너는 **후보를 넓게** 잡는다. 보안 교육용 스킬이면 예시 코드가 걸릴 수 있으니 4단계에서 맥락으로 판단하되, "예시라서 괜찮다"는 판단은 실제로 실행 경로에 없는지 확인한 뒤에만.
