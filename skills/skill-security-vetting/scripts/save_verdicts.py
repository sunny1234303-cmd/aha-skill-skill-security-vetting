#!/usr/bin/env python3
"""
점검 판정 기록 (표준 라이브러리만, 네트워크 없음).

  python3 -I save_verdicts.py <점검폴더>/scan.json <점검폴더>/review.json

review.json (Claude가 4단계를 끝낸 뒤 점검 폴더 안에 쓴다):
{
  "저장소": "owner/repo", "커밋": "<40자 SHA>", "대상": "skills/foo", "최종판정": "🟢|🟡|🔴",
  "항목": [ {"파일": "...", "줄": 12, "분류": "...", "설명": "...",
            "판정": "확인됨|확인 필요|오탐", "이유": "한 줄", "확인할 것": "확인 필요일 때만: 정확히 무엇을 어떻게"} ]
}

- 항목의 '내용'은 review.json이 아니라 scan.json에서 가져온다(점검 대상 파일이 판정 기록을 조작하지 못하게).
- 최종판정은 항목 판정으로 검산한다(확인된 위험 → 🔴만, 확인됨·확인 필요 있음 → 🟢 불가). 선택: "독립검증": true|false, 스캔 밖 항목의 "심각도".
- 내용·이유·확인할 것의 키·토큰 값은 [REDACTED]로 가려 저장한다.
- 결과는 ~/.claude/skills/skill-security-vetting/state/verdicts/<owner>__<repo>.json 에 최신 기록이 맨 앞(최대 10개).
- 다음 점검(업데이트) 때 scan.py --prior 로 넘기면 같은 항목에 이전 판정이 붙고 '새 항목'이 구분된다.
"""
import json
import os
import re
import sys
import time

SK = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

def state_dir(sk):
    """기록 폴더: ~/.claude/skills/ 에 직접 설치했으면 스킬 안 state/, 플러그인 등 다른 위치면 업데이트돼도 남는 ~/.claude/skill-security-vetting-state/"""
    home = os.path.expanduser("~")
    if os.path.realpath(sk) == os.path.realpath(os.path.join(home, ".claude", "skills", "skill-security-vetting")):
        return os.path.join(sk, "state")
    return os.path.join(home, ".claude", "skill-security-vetting-state")


VERDICTS = os.path.join(state_dir(SK), "verdicts")
OK_JUDGE = {"확인됨", "확인 필요", "오탐"}

# 기록에 코드 줄을 남길 때 키·토큰 값은 가린다 (점검 대상에 진짜 키가 들어 있어도 판정 기록에 복사되지 않게)
SECRET_PATTERNS = [
    re.compile(r"sk-(ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"https://(discord(app)?\.com/api/webhooks|hooks\.slack\.com/services)/\S+"),
]
ASSIGN_SECRET = re.compile(r"((?:api[_-]?key|secret|token|passw(?:or)?d|auth)[\w-]*[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9_\-+/=.]{12,})", re.I)


def redact(text):
    t = str(text)
    for rx in SECRET_PATTERNS:
        t = rx.sub("[REDACTED]", t)
    return ASSIGN_SECRET.sub(lambda m: m.group(1) + "[REDACTED]", t)


def allowed_final(items):
    """항목별 판정에서 허용되는 최종판정을 코드로 계산 (Claude가 말로 주장한 판정을 그대로 믿지 않음)."""
    conf_high = [i for i in items if i["판정"] == "확인됨" and i.get("심각도") == "위험"]
    conf = [i for i in items if i["판정"] == "확인됨"]
    pend = [i for i in items if i["판정"] == "확인 필요"]
    if conf_high:
        return {"🔴"}, f"확인된 위험 {len(conf_high)}개"
    if conf or pend:
        return {"🟡", "🔴"}, f"확인됨 {len(conf)} · 확인 필요 {len(pend)}"
    return {"🟢", "🟡", "🔴"}, "확인됨·확인 필요 0"


def key(f):
    return (f.get("파일", ""), f.get("분류", ""), f.get("설명", ""))


def main():
    if len(sys.argv) != 3:
        sys.exit("사용법: python3 -I save_verdicts.py <scan.json> <review.json>")
    with open(sys.argv[1], encoding="utf-8") as f:
        scan = json.load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        rv = json.load(f)

    repo = str(rv.get("저장소", ""))
    sha = str(rv.get("커밋", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}", repo):
        sys.exit("중단: 저장소는 owner/repo 형식")
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        sys.exit("중단: 커밋은 16진수 SHA")
    final = str(rv.get("최종판정", ""))
    if final not in ("🟢", "🟡", "🔴"):
        sys.exit("중단: 최종판정은 🟢/🟡/🔴")

    by = {}
    for f in scan.get("발견", []):
        by.setdefault(key(f), []).append(f)

    items, missing = [], []
    for it in rv.get("항목", []):
        j = str(it.get("판정", ""))
        if j not in OK_JUDGE:
            sys.exit(f"중단: 판정은 {sorted(OK_JUDGE)} 중 하나 — {it}")
        if j == "확인 필요" and not str(it.get("확인할 것", "")).strip():
            sys.exit(f"중단: '확인 필요'는 '확인할 것'(정확히 무엇을 어떻게)을 적어야 합니다 — {it.get('파일')}:{it.get('줄')}")
        cands = by.get(key(it), [])
        m = next((c for c in cands if c.get("줄") == it.get("줄")), cands[0] if cands else None)
        sev = m.get("심각도", "") if m else (it.get("심각도") if it.get("심각도") in ("위험", "주의") else "주의")
        rec = {"파일": it.get("파일", ""), "줄": it.get("줄", 0), "분류": it.get("분류", ""), "설명": it.get("설명", ""),
               "내용": redact(m.get("내용", "")) if m else "", "심각도": sev,
               "판정": j, "이유": redact(str(it.get("이유", ""))[:300])}
        if j == "확인 필요":
            rec["확인할 것"] = redact(str(it["확인할 것"])[:300])
        if not m:
            rec["스캔밖"] = True  # 직접 읽기에서 찾은 항목(스캐너가 못 잡은 것)
            missing.append(f"{rec['파일']}:{rec['줄']}")
        items.append(rec)

    # 스캔에서 나왔는데 판정을 안 적은 위험 항목은 기록 거부 (판정 없이 넘어가는 것 방지)
    judged = {key(i) for i in items}
    unjudged_high = [f"{f['파일']}:{f['줄']}" for f in scan.get("발견", []) if f.get("심각도") == "위험" and key(f) not in judged]
    if unjudged_high:
        sys.exit("중단: 판정을 적지 않은 '위험' 항목이 있습니다 — " + ", ".join(unjudged_high[:10]))

    # 최종판정 검산: 확인된 위험이 있으면 🔴만, 확인됨·확인 필요가 하나라도 있으면 🟢 불가
    ok, why = allowed_final(items)
    if final not in ok:
        sys.exit(f"중단: 최종판정 {final}은 항목 판정과 맞지 않습니다({why} → 가능: {'/'.join(sorted(ok))}). "
                 "항목 판정을 다시 보거나 최종판정을 고치세요.")
    indep = rv.get("독립검증")
    if indep not in (None, True, False):
        sys.exit("중단: 독립검증은 true/false")

    os.makedirs(VERDICTS, exist_ok=True)
    path = os.path.join(VERDICTS, repo.replace("/", "__") + ".json")
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        d = {"저장소": repo, "기록": []}
    entry = {"커밋": sha, "날짜": time.strftime("%Y-%m-%d"), "대상": str(rv.get("대상", ""))[:200],
             "최종판정": final, "검산": why, "독립검증": bool(indep), "파일수": scan.get("파일수"), "항목": items}
    d["기록"] = [entry] + [r for r in d.get("기록", []) if not (r.get("커밋") == sha and r.get("대상") == entry["대상"])]
    d["기록"] = d["기록"][:10]
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    cnt = {j: sum(1 for i in items if i["판정"] == j) for j in ("확인됨", "확인 필요", "오탐")}
    print(f"판정 기록: {path.replace(os.path.expanduser('~'), '~')} — 확인됨 {cnt['확인됨']} · 확인 필요 {cnt['확인 필요']} · 오탐 {cnt['오탐']}"
          + (f" · 스캔 밖 직접 발견 {len(missing)}" if missing else ""))


if __name__ == "__main__":
    main()
