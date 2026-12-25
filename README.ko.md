# mcpspec-gate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-mcpspec-gate-mcp-08dd0683/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-mcpspec-gate-mcp-08dd0683)

[![Glama](https://glama.ai/mcp/servers/voni1004-png/mcpspec-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/mcpspec-gate-mcp)

MCP 서버와 Agent Skill을 **배포하거나 도입하기 전에** 점검하는 오프라인 MCP 서버 겸 CLI입니다. 도구 JSON Schema를 **Claude·OpenAI strict·Gemini** 기준으로 교차 검사하고, 도구 정의와 스킬 문서의 **컨텍스트 토큰 예산**을 추정하며, **`server.json`·`pyproject.toml`·`llms.txt`·`SKILL.md`·`README`·`mcp.json` 정합성**을 확인하고, 설명·문서 속 **숨은 유니코드와 의심스러운 지시 패턴**(참고용)을 찾고, **에이전트 발견성 점수**를 매깁니다. 검사 대상 서버를 실행하지 않고, Python 소스는 `ast.parse`로만 분석하며(import·실행 없음), 네트워크와 서브프로세스를 쓰지 않습니다.

mcp-name: io.github.voni1004-png/mcpspec-gate-mcp

## AI 에이전트용

- 탐색 파일: [`llms.txt`](llms.txt), [`skills/mcpspec-gate/SKILL.md`](skills/mcpspec-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json)
- GitHub에서 바로 실행(PyPI 등록 전에도 동작): `uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate-mcp`
- 모든 툴은 `schema_version`, `ok`, `status`(PASS/WARN/FAIL), `summary`, `issues[]{code,severity,location,message,fix_hint}`, `next_action`, `truncated` JSON 엔벨로프를 반환합니다.
- 입력: `tools/list` JSON 스냅샷, Python 서버 소스 파일·프로젝트 디렉터리(정적 AST 추출), 인라인 `content`. 경로는 `MCPSPEC_ALLOWED_DIRS`(기본: 현재 디렉터리) 안에서 해석되며 원격 URL은 거부됩니다.

## 툴

| 툴 | 용도 |
|---|---|
| `mcpspec_audit_schema_compat` | Claude·OpenAI strict·Gemini(레거시 parameters, gemini_json_schema) 스키마 호환성 교차 검사와 도구×대상 매트릭스 |
| `mcpspec_budget_tokens` | 도구 정의·SKILL.md·AGENTS.md·llms.txt의 근사 토큰 비용(`is_approximate: true`)과 압축 포인트 |
| `mcpspec_check_manifest_sync` | 매니페스트·문서·도구 정의 간 이름·버전·도구명·설치 명령 불일치 검출 |
| `mcpspec_scan_hidden_chars` | BiDi·제로폭·태그 문자·호모글리프·지시 무시/비밀 유출 유도 문구 탐지(advisory) |
| `mcpspec_score_discoverability` | 트리거 명확성·파라미터 설명·예시·메타데이터 완성도 기반 0~100점과 개선 체크리스트 |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate compat tools.json --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate manifest . --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate discover . --json
```

`python -m mcpspec_gate_mcp`는 MCP stdio 서버를 시작합니다. 종료 코드: `0` PASS/WARN, `1` FAIL, `3` 입력·보안 오류.

## 보안 기본값

- 완전 오프라인: 네트워크·소켓·DNS·서브프로세스 0, 대상 서버 미실행, Python 소스 미실행.
- 경로는 `MCPSPEC_ALLOWED_DIRS`로 제한하며 `..`, 심볼릭 링크/정션, UNC, URL, `~`를 거부합니다.
- 토큰 패턴·이메일·호스트 절대경로는 모든 출력에서 마스킹되고, 숨은 문자는 코드포인트로만 표시됩니다.

## 한계

정적 휴리스틱 검사이며 제공자 규칙은 바뀔 수 있습니다. 토큰 수는 근사치이고, 숨은 문자·지시 패턴 결과는 참고용입니다. Python 추출은 FastMCP 스키마 생성을 근사하므로 정확한 런타임 스키마는 `tools/list` 스냅샷을 쓰세요. FastMCP가 만든 스키마는 보통 `additionalProperties: false`가 없고 선택 파라미터가 `required`에 없어 `openai_strict`에서 비호환으로 나오며, 이 서버의 `content` 유니온 타입(`str | dict | list`)은 `gemini` 레거시 대상에서 지적될 수 있습니다. 이는 생성된 스키마의 특성이며 런타임 오류가 아닙니다.

## 라이선스

MIT
