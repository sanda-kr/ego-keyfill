# ego-keyfill (한국어 가이드)

**AI 브라우저 에이전트가 비밀번호를 단 한 글자도 보지 않고 로컬 브라우저에 로그인할 수 있게 해 주는 Rust CLI & MCP 서버**

> English documentation: [README.md](README.md)

`ego-keyfill`은 **OS 네이티브 키체인**(macOS `Security.framework`, Linux Secret Service, Windows Credential Manager)에서 비밀번호와 2FA TOTP 시드를 로컬 Rust 프로세스가 직접 읽어, **LLM 컨텍스트·에이전트 서버·stdout·디스크 평문 노출 없이** 브라우저의 `<input type="password">` 입력칸에 블라인드 주입합니다.

- **Chrome DevTools Protocol (`--cdp-url http://127.0.0.1:9222`)**: Chrome, Chromium, Brave, Edge, Playwright, Puppeteer 범용 지원 (순수 Rust, Node 불필요)
- **`ego-browser` (ego-lite)**: 1회용 Same-UID + 256-bit Nonce Unix 도메인 소켓 핸드오프 기본 지원
- **MCP 서버 (`ego-keyfill mcp`)**: Claude Code, Cursor, Codex, Antigravity, OpenClaw, Hermes 바로 연동

---

## 6중 보안 방어 구조

1. **평문 디스크 저장 제로:** 비밀번호·아이디·TOTP 시드는 OS 키체인에만 암호화 저장되며, `~/.config/ego-keyfill/registry.json` (`chmod 0600`)에는 용도 설명·태그·허용 Origin·마스킹 힌트(`al***@example.com`)만 기록됩니다.
2. **구조적 열람 불가:** CLI와 MCP 모두 `get`/`export`/`dump` 명령 자체가 존재하지 않습니다.
3. **엄격한 HTTPS Origin Allowlist + TOCTOU 이중 검증:** 허용된 정확한 Origin과 일치할 때만 키체인을 읽고, 주입 직전에도 재검증합니다 (`nid.naver.com.evil.com` 등 차단). CDP 모드는 로컬 루프백(`127.0.0.1`/`localhost`)만 허용합니다.
4. **`<input type="password">` 전용 가드 + 외부 Form Action 차단:** 프롬프트 인젝션으로 비밀번호를 일반 텍스트 입력창이나 외부 도메인 폼으로 빼돌리는 공격을 차단합니다.
5. **1회용 Same-UID Unix 소켓 / 인메모리 CDP 주입 + `zeroize`:** 비밀값은 `zeroize::Zeroizing`으로 메모리 소거되며, `ego-browser` 모드는 `chmod 0600` + macOS `getpeereid()` 동일 UID 검증 + 1회용 Nonce 소켓 전달 직후 소켓을 즉시 삭제합니다.
6. **macOS 네이티브 승인 팝업 + 출력 마스킹 + 감사 로그:** 기본값은 매 주입 시 macOS 승인 팝업 표시(`--no-confirm`으로 개별 해제 가능), 서브프로세스 출력의 평문/URL/Base64 변형까지 `[REDACTED]` 치환, `~/.config/ego-keyfill/audit.jsonl`에 전 이력 기록.

---

## 설치

```bash
cargo install --git https://github.com/sanda-kr/ego-keyfill
```

---

## 빠른 사용법

### 1) 로컬 터미널에서 계정 등록 (비밀번호 숨김 입력)
```bash
ego-keyfill add naver-personal \
  --origin https://nid.naver.com \
  -d "개인 네이버 계정 — 블로그·브랜드 커넥트용" \
  --tag naver --tag personal \
  --user-selector '#id' \
  --pass-selector '#pw' \
  --submit-selector '#log\.login'
```
- `--username`을 생략하면 터미널에서 아이디 → 용도 설명 → 비밀번호(숨김) 순으로 대화형 입력합니다.
- 2FA OTP가 있으면 `--totp`, 승인 팝업 없이 자동 입력하려면 `--no-confirm`을 추가하세요.

### 2) 비밀번호 재입력 없이 아이디·설명·태그만 수정
```bash
ego-keyfill update naver-personal \
  --username my_naver_id \
  -d "개인 네이버 계정 — 브랜드 커넥트·쇼핑 커넥트용" \
  --tag naver --tag personal --tag brandconnect
```

### 3) 다계정 환경에서 에이전트 자동 매칭 및 로그인
```bash
# 현재 URL에 허용된 계정 목록 + 용도 설명 조회 (비밀번호 노출 0바이트)
ego-keyfill match --url "https://nid.naver.com/nidlogin.login"

# Chrome / Playwright (로컬 CDP)
ego-keyfill fill --cdp-url http://127.0.0.1:9222 --alias naver-personal

# ego-browser (ego-lite)
ego-keyfill fill --space "my-space" --page "p1" --alias naver-personal --input-mode insert-text

# 감사 로그 조회
ego-keyfill audit --limit 20
```

### 4) MCP 서버 등록
```json
{
  "mcpServers": {
    "ego-keyfill": {
      "command": "ego-keyfill",
      "args": ["mcp"]
    }
  }
}
```
노출 MCP 툴: `keyfill_find_for_url`, `keyfill_list_aliases`, `keyfill_blind_fill`, `keyfill_audit_recent`

---

## 라이선스

MIT © 2026 [SANDA Inc.](https://github.com/sanda-kr)
