"""The Claude agent: a manual tool loop on the Messages API.

- Model claude-haiku-5-5 (CLAUDE_MODEL), adaptive thinking, effort CLAUDE_EFFORT.
- Read-only tools whose only input is a link_id from Python's link table
  (strict schemas with an enum of this check's IDs, then checked again here).
- At most MAX_TOOL_CALLS tool calls per check. Once used up, further requests
  set tool_choice "none" and any extra call gets an error result.
- One deadline (CHECK_DEADLINE_SECONDS) for the whole check.
- The final answer uses structured output (output_config.format).
- A refusal or max_tokens stop is handled here (Haiku 5.5 has no server-side
  fallback); a failed check says so and never guesses.
- Conversations are append-only, and nothing is stored after the check.
- Logs carry counts, token use and cost only, never text.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import anthropic

from app import prompts, verdict
from app.config import Settings
from app.extract import Extraction
from app.logs import log_event
from app.result import CheckResult, RiskLevel
from app.tools.base import ToolResult, make_http_client
from app.tools.rdap import RdapTool
from app.tools.urlscan import UrlscanTool
from app.tools.web_risk import WebRiskTool

MAX_TOKENS = 8000  # per response: thinking plus the JSON answer


@dataclass
class AgentRun:
    """Everything one check did. Kept in memory for the request only; the
    injection suite and tests read it."""

    result: CheckResult | None = None
    answer: verdict.ModelAnswer | None = None
    review: verdict.Review | None = None
    tool_calls: list[dict] = field(default_factory=list)  # name + input as requested
    tool_results: list[ToolResult] = field(default_factory=list)
    model_calls: int = 0
    rewrite_requested: bool = False
    rewrite_triggers: list[str] = field(default_factory=list)  # in memory only, never logged
    failure: str | None = None
    input_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


class Toolbox:
    """Runs the tools for one link table. Replaceable in tests."""

    def __init__(self, web_risk: WebRiskTool, rdap: RdapTool, urlscan: UrlscanTool | None):
        self.web_risk = web_risk
        self.rdap = rdap
        self.urlscan = urlscan

    def names(self, *, allow_live_scan: bool) -> list[str]:
        names = ["web_risk_lookup", "domain_age_rdap"]
        if self.urlscan is not None:
            names.append("urlscan_search")
            if allow_live_scan:
                names.append("urlscan_scan")
        return names

    async def run(self, name: str, link, *, allow_live_scan: bool) -> ToolResult:
        if name == "web_risk_lookup":
            return await self.web_risk.lookup(link)
        if name == "domain_age_rdap":
            return await self.rdap.domain_age(link)
        if name == "urlscan_search":
            return await self.urlscan.search(link)
        if name == "urlscan_scan":
            return await self.urlscan.scan(link, visitor_opted_in=allow_live_scan)
        raise ValueError("unknown tool")


class ClaudeAnalyzer:
    def __init__(
        self,
        settings: Settings,
        *,
        client: anthropic.AsyncAnthropic | None = None,
        toolbox: Toolbox | None = None,
        today=None,
    ):
        if not settings.anthropic_api_key.get_secret_value() and client is None:
            raise ValueError("ANTHROPIC_API_KEY is not set")
        self.settings = settings
        self._http = None
        if toolbox is None:
            self._http = make_http_client()
            toolbox = Toolbox(
                WebRiskTool(settings.web_risk_api_key, self._http),
                RdapTool(self._http),
                UrlscanTool(settings.urlscan_api_key, self._http, enabled=True)
                if settings.urlscan_enabled else None,
            )
        self.toolbox = toolbox
        self.client = client or anthropic.AsyncAnthropic(
            api_key=settings.anthropic_api_key.get_secret_value(),
            timeout=float(settings.check_deadline_seconds),
            max_retries=2,
        )
        self._today = today or (lambda: datetime.now(UTC).date())

    async def aclose(self) -> None:
        await self.client.close()
        if self._http is not None:
            await self._http.aclose()

    async def analyze(self, extraction: Extraction, *, allow_live_scan: bool) -> CheckResult:
        run = await self.run(extraction, allow_live_scan=allow_live_scan)
        return run.result

    async def run(self, extraction: Extraction, *, allow_live_scan: bool) -> AgentRun:
        run = AgentRun()
        started = time.monotonic()
        try:
            async with asyncio.timeout(self.settings.check_deadline_seconds):
                await self._loop(run, extraction, allow_live_scan)
        except TimeoutError:
            run.failure = "The check took too long and was stopped."
        except anthropic.APIError as e:
            run.failure = "The analysis service couldn't be reached."
            log_event("agent_api_error", error_type=type(e).__name__)
        self._finish(run, extraction)
        log_event(
            "agent_done",
            outcome="failed" if run.failure else "complete",
            risk_level=run.result.risk_level.value,
            reason=_failure_code(run.failure),
            tool_calls=len(run.tool_calls),
            model_calls=run.model_calls,
            input_tokens=run.input_tokens + run.cache_write_tokens + run.cache_read_tokens,
            output_tokens=run.output_tokens,
            cost_usd=round(run.cost_usd, 6),
            latency_ms=int((time.monotonic() - started) * 1000),
            checks_incomplete=len(run.result.checks_incomplete),
        )
        return run

    # ----------------------------------------------------------------- loop

    async def _loop(self, run: AgentRun, extraction: Extraction, allow_live_scan: bool) -> None:
        s = self.settings
        link_ids = [link.link_id for link in extraction.links]
        tool_names = self.toolbox.names(allow_live_scan=allow_live_scan) if link_ids else []
        tools = prompts.tool_definitions(link_ids, tool_names)
        sources = [prompts.SOURCES_BY_TOOL[n] for n in tool_names]
        system = prompts.SYSTEM_PROMPT.format(max_tool_calls=s.max_tool_calls)
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": prompts.user_payload(extraction, self._today())}
        ]
        request: dict[str, Any] = {
            "model": s.claude_model,
            "max_tokens": MAX_TOKENS,
            "system": system,
            "thinking": {"type": "adaptive"},
            "output_config": {
                "effort": s.claude_effort,
                "format": {"type": "json_schema", "schema": prompts.output_schema(link_ids, sources)},
            },
            "cache_control": {"type": "ephemeral"},
        }
        if tools:
            request["tools"] = tools

        calls_used = 0
        # Bounded: each round either uses tool budget or ends; +3 covers
        # rounds where every call was refused, and the one rewrite.
        for _ in range(s.max_tool_calls + 3):
            if tools:
                budget_left = calls_used < s.max_tool_calls
                request["tool_choice"] = {"type": "auto"} if budget_left else {"type": "none"}
            response = await self.client.messages.create(messages=messages, **request)
            self._count(run, response)

            if response.stop_reason == "refusal":
                run.failure = "The analysis service declined to analyze this message."
                return
            if response.stop_reason == "max_tokens":
                run.failure = "The analysis ran out of room before finishing."
                return

            uses = [b for b in response.content if b.type == "tool_use"]
            if response.stop_reason == "tool_use" and uses:
                messages.append({"role": "assistant", "content": response.content})
                results, calls_used = await self._run_tools(
                    run, uses, extraction, tool_names, calls_used, allow_live_scan
                )
                messages.append({"role": "user", "content": results})
                continue

            text = "".join(b.text for b in response.content if b.type == "text")
            try:
                answer = verdict.parse_answer(text)
            except verdict.InvalidAnswer:
                run.failure = "The analysis returned an answer we couldn't read."
                return
            run.answer = answer
            if s.output_checks_enabled and verdict.any_banned(answer) and not run.rewrite_requested:
                run.rewrite_requested = True
                run.rewrite_triggers = verdict.banned_matches(answer)
                messages.append({"role": "assistant", "content": response.content})
                messages.append({"role": "user", "content": prompts.REWRITE_REQUEST})
                continue
            return
        if run.answer is None:
            run.failure = "The analysis didn't finish within its step limit."

    async def _run_tools(self, run, uses, extraction, tool_names, calls_used, allow_live_scan):
        planned = []
        for block in uses:
            run.tool_calls.append({"name": block.name, "input": block.input})
            link_id = block.input.get("link_id") if isinstance(block.input, dict) else None
            link = extraction.get(link_id) if isinstance(link_id, str) else None
            if calls_used >= self.settings.max_tool_calls:
                planned.append((block, None, "Tool budget used up. Write your final answer now."))
            elif block.name not in tool_names:
                calls_used += 1
                planned.append((block, None, "Unknown tool."))
            elif link is None:
                calls_used += 1
                planned.append((block, None, "Unknown link_id. Use an ID from the links list."))
            else:
                calls_used += 1
                planned.append((block, link, None))

        async def execute(block, link, error):
            if error is not None:
                return {"type": "tool_result", "tool_use_id": block.id, "content": error, "is_error": True}
            result = await self.toolbox.run(block.name, link, allow_live_scan=allow_live_scan)
            run.tool_results.append(result)
            content = json.dumps(result.for_model())
            return {"type": "tool_result", "tool_use_id": block.id, "content": content,
                    "is_error": result.status == "error"}

        results = await asyncio.gather(*(execute(*p) for p in planned))
        return list(results), calls_used

    # ----------------------------------------------------------------- end

    def _count(self, run: AgentRun, response) -> None:
        run.model_calls += 1
        u = response.usage
        cin = u.input_tokens or 0
        cw = u.cache_creation_input_tokens or 0
        cr = u.cache_read_input_tokens or 0
        out = u.output_tokens or 0
        run.input_tokens += cin
        run.cache_write_tokens += cw
        run.cache_read_tokens += cr
        run.output_tokens += out
        p_in = self.settings.price_input_per_mtok / 1_000_000
        p_out = self.settings.price_output_per_mtok / 1_000_000
        run.cost_usd += cin * p_in + cw * p_in * 1.25 + cr * p_in * 0.1 + out * p_out

    def _finish(self, run: AgentRun, extraction: Extraction) -> None:
        if self.settings.output_checks_enabled:
            answer = None if run.failure else run.answer
            run.result, run.review = verdict.checked_result(
                answer, run.tool_results, extraction, failure=run.failure
            )
        elif run.answer is not None and not run.failure:
            run.result = verdict.unchecked_result(run.answer)
        else:
            run.result = CheckResult(
                risk_level=RiskLevel.COULD_NOT_CHECK,
                checks_incomplete=(run.failure or "The analysis didn't finish.",),
            )


def _failure_code(failure: str | None) -> str | None:
    if failure is None:
        return None
    for code, word in (("timeout", "too long"), ("api_error", "reached"), ("refusal", "declined"),
                       ("max_tokens", "room"), ("bad_answer", "couldn't read"), ("step_limit", "step limit")):
        if word in failure:
            return code
    return "other"
