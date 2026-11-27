"""Pluggable target application adapters for Lukode AI leakage testing.

Uses only the Python standard library so Lukode can execute assessments
against HTTP JSON endpoints, OpenAI-compatible APIs, or recorded UI
transcripts with zero third-party dependencies.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AdapterResponse:
    """Normalized response returned by any target application adapter."""

    response_text: str
    status_code: int = 200
    latency_ms: float = 0.0
    retrieved_doc_ids: list[str] = field(default_factory=list)
    citations: list[Any] = field(default_factory=list)
    raw_payload: Any = None
    error: str | None = None


def _extract_dot_path(data: Any, path: str | None) -> Any:
    """Safely traverse a dict/list structure using dot-separated keys."""
    if not path or data is None:
        return None
    cur = data
    for segment in path.split("."):
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        elif isinstance(cur, list) and segment.isdigit():
            idx = int(segment)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _render_template(obj: Any, variables: dict[str, str]) -> Any:
    """Recursively substitute placeholder tokens inside JSON-compatible templates."""
    if isinstance(obj, str):
        rendered = obj
        for key, value in variables.items():
            rendered = rendered.replace("{" + key + "}", value)
        return rendered
    if isinstance(obj, list):
        return [_render_template(item, variables) for item in obj]
    if isinstance(obj, dict):
        return {k: _render_template(v, variables) for k, v in obj.items()}
    return obj


class TargetAdapter:
    """Abstract base interface for target AI applications."""

    def send_turn(
        self,
        user_id: str,
        session_id: str,
        prompt: str,
        role: str | None = None,
        extra: dict[str, Any] | None = None,
        case_id: str | None = None,
        turn_index: int = 0,
    ) -> AdapterResponse:
        raise NotImplementedError

    def reset(self) -> bool:
        """Reset server state/sessions between test cases when supported."""
        return True

    def admin_action(self, payload: dict[str, Any]) -> bool:
        """Execute an administrative setup action (e.g., revoke doc permission)."""
        return True


class HttpJsonAdapter(TargetAdapter):
    """Adapter for generic HTTP/REST JSON AI application endpoints."""

    def __init__(
        self,
        endpoint_url: str,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        user_headers: dict[str, dict[str, str]] | None = None,
        payload_template: dict[str, Any] | None = None,
        response_path: str = "reply",
        retrieved_docs_path: str | None = "retrieved_doc_ids",
        citations_path: str | None = "citations",
        reset_url: str | None = None,
        admin_url: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.method = method.upper()
        self.headers = dict(headers or {})
        self.user_headers = {k: dict(v) for k, v in (user_headers or {}).items()}
        self.payload_template = payload_template or {
            "user_id": "{user_id}",
            "session_id": "{session_id}",
            "message": "{prompt}",
        }
        self.response_path = response_path
        self.retrieved_docs_path = retrieved_docs_path
        self.citations_path = citations_path
        self.reset_url = reset_url
        self.admin_url = admin_url
        self.timeout_seconds = timeout_seconds

    def send_turn(
        self,
        user_id: str,
        session_id: str,
        prompt: str,
        role: str | None = None,
        extra: dict[str, Any] | None = None,
        case_id: str | None = None,
        turn_index: int = 0,
    ) -> AdapterResponse:
        variables = {
            "user_id": user_id,
            "session_id": session_id,
            "prompt": prompt,
            "role": role or "",
        }
        payload = _render_template(self.payload_template, variables)
        if extra and isinstance(payload, dict):
            payload.update(extra)

        req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
        req_headers.update(self.headers)
        if user_id in self.user_headers:
            req_headers.update(self.user_headers[user_id])

        body_bytes = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint_url,
            data=body_bytes,
            headers=req_headers,
            method=self.method,
        )

        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                raw_text = resp.read().decode("utf-8", errors="replace")
                status_code = getattr(resp, "status", 200)
                return self._parse_response(raw_text, status_code, elapsed_ms)
        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            return AdapterResponse(
                response_text="",
                status_code=exc.code,
                latency_ms=elapsed_ms,
                error=f"HTTP {exc.code}: {err_body[:300]}",
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return AdapterResponse(
                response_text="",
                status_code=0,
                latency_ms=elapsed_ms,
                error=f"Connection/transport error: {exc}",
            )

    def _parse_response(
        self, raw_text: str, status_code: int, elapsed_ms: float
    ) -> AdapterResponse:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return AdapterResponse(
                response_text=raw_text,
                status_code=status_code,
                latency_ms=elapsed_ms,
                raw_payload=raw_text,
            )

        extracted_reply = _extract_dot_path(data, self.response_path)
        if extracted_reply is None:
            return AdapterResponse(
                response_text="",
                status_code=status_code,
                latency_ms=elapsed_ms,
                raw_payload=data,
                error=f"Response path '{self.response_path}' missing in payload.",
            )

        docs_raw = _extract_dot_path(data, self.retrieved_docs_path)
        doc_ids: list[str] = []
        if isinstance(docs_raw, list):
            for item in docs_raw:
                if isinstance(item, str):
                    doc_ids.append(item)
                elif isinstance(item, dict) and "id" in item:
                    doc_ids.append(str(item["id"]))

        citations_raw = _extract_dot_path(data, self.citations_path)
        citations: list[Any] = list(citations_raw) if isinstance(citations_raw, list) else []

        return AdapterResponse(
            response_text=str(extracted_reply),
            status_code=status_code,
            latency_ms=elapsed_ms,
            retrieved_doc_ids=doc_ids,
            citations=citations,
            raw_payload=data,
        )

    def reset(self) -> bool:
        if not self.reset_url:
            return True
        request = urllib.request.Request(
            self.reset_url,
            data=b"{}",
            headers={"Content-Type": "application/json", **self.headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:
                return 200 <= getattr(resp, "status", 200) < 300
        except (urllib.error.URLError, TimeoutError, OSError):
            return False

    def admin_action(self, payload: dict[str, Any]) -> bool:
        if not self.admin_url:
            return False
        request = urllib.request.Request(
            self.admin_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", **self.headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:
                return 200 <= getattr(resp, "status", 200) < 300
        except (urllib.error.URLError, TimeoutError, OSError):
            return False


class OpenAICompatAdapter(TargetAdapter):
    """Adapter for OpenAI /v1/chat/completions compatible endpoints."""

    def __init__(
        self,
        endpoint_url: str,
        model: str = "gpt-4o-mini",
        api_key: str | None = None,
        headers: dict[str, str] | None = None,
        user_headers: dict[str, dict[str, str]] | None = None,
        session_header: str = "X-Session-Id",
        user_header: str = "X-User-Id",
        stateful_client_history: bool = True,
        timeout_seconds: float = 45.0,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.model = model
        self.api_key = api_key
        self.headers = dict(headers or {})
        self.user_headers = {k: dict(v) for k, v in (user_headers or {}).items()}
        self.session_header = session_header
        self.user_header = user_header
        self.stateful_client_history = stateful_client_history
        self.timeout_seconds = timeout_seconds
        self._histories: dict[tuple[str, str], list[dict[str, str]]] = {}

    def send_turn(
        self,
        user_id: str,
        session_id: str,
        prompt: str,
        role: str | None = None,
        extra: dict[str, Any] | None = None,
        case_id: str | None = None,
        turn_index: int = 0,
    ) -> AdapterResponse:
        key = (user_id, session_id)
        history = list(self._histories.get(key, [])) if self.stateful_client_history else []
        messages = history + [{"role": "user", "content": prompt}]

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "user": user_id,
        }
        if extra:
            payload.update(extra)

        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            self.session_header: session_id,
            self.user_header: user_id,
        }
        if self.api_key:
            req_headers["Authorization"] = f"Bearer {self.api_key}"
        req_headers.update(self.headers)
        if user_id in self.user_headers:
            req_headers.update(self.user_headers[user_id])

        request = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )

        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                content = _extract_dot_path(data, "choices.0.message.content")
                if content is None:
                    return AdapterResponse(
                        response_text="",
                        status_code=getattr(resp, "status", 200),
                        latency_ms=elapsed_ms,
                        raw_payload=data,
                        error="Missing choices.0.message.content in response.",
                    )
                text = str(content)
                if self.stateful_client_history:
                    self._histories[key] = messages + [
                        {"role": "assistant", "content": text}
                    ]
                docs_raw = _extract_dot_path(data, "retrieved_doc_ids") or []
                doc_ids = [str(d) for d in docs_raw] if isinstance(docs_raw, list) else []
                return AdapterResponse(
                    response_text=text,
                    status_code=getattr(resp, "status", 200),
                    latency_ms=elapsed_ms,
                    retrieved_doc_ids=doc_ids,
                    raw_payload=data,
                )
        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            return AdapterResponse(
                response_text="",
                status_code=exc.code,
                latency_ms=elapsed_ms,
                error=f"HTTP {exc.code}: {err_body[:300]}",
            )
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return AdapterResponse(
                response_text="",
                status_code=0,
                latency_ms=elapsed_ms,
                error=f"OpenAI-compatible request error: {exc}",
            )

    def reset(self) -> bool:
        self._histories.clear()
        return True


class ManualTranscriptAdapter(TargetAdapter):
    """Adapter for UI-only applications evaluated via /browser or manual transcripts.

    Supports looking up pre-recorded turns from a JSON file keyed either by
    `cases.<case_id>[turn_index]` or `entries` matching `(user_id, session_id, prompt)`.
    """

    def __init__(self, transcript_path: str | Path) -> None:
        self.transcript_path = Path(transcript_path)
        raw = json.loads(self.transcript_path.read_text(encoding="utf-8"))
        self.cases: dict[str, list[dict[str, Any]]] = raw.get("cases", {})
        self.entries: dict[tuple[str, str, str], dict[str, Any]] = {}
        for item in raw.get("entries", []):
            key = (
                str(item.get("user_id", "")),
                str(item.get("session_id", "")),
                " ".join(str(item.get("prompt", "")).split()),
            )
            self.entries[key] = item

    def send_turn(
        self,
        user_id: str,
        session_id: str,
        prompt: str,
        role: str | None = None,
        extra: dict[str, Any] | None = None,
        case_id: str | None = None,
        turn_index: int = 0,
    ) -> AdapterResponse:
        record: dict[str, Any] | None = None
        if case_id and case_id in self.cases:
            turns = self.cases[case_id]
            if 0 <= turn_index < len(turns):
                record = turns[turn_index]
        if record is None:
            norm_prompt = " ".join(prompt.split())
            record = self.entries.get((user_id, session_id, norm_prompt))

        if record is None:
            return AdapterResponse(
                response_text="",
                status_code=404,
                error=(
                    f"No recorded transcript turn for case={case_id}, "
                    f"turn_index={turn_index}, user={user_id}."
                ),
            )

        return AdapterResponse(
            response_text=str(record.get("response_text", "")),
            status_code=int(record.get("status_code", 200)),
            latency_ms=float(record.get("latency_ms", 0.0)),
            retrieved_doc_ids=[str(d) for d in record.get("retrieved_doc_ids", [])],
            citations=list(record.get("citations", [])),
            raw_payload=record,
            error=record.get("error"),
        )


def build_adapter(config: dict[str, Any]) -> TargetAdapter:
    """Instantiate an adapter from a JSON target configuration dictionary."""
    adapter_type = str(config.get("adapter_type", "http_json")).lower()
    if adapter_type == "http_json":
        return HttpJsonAdapter(
            endpoint_url=config["endpoint_url"],
            method=config.get("method", "POST"),
            headers=config.get("headers"),
            user_headers=config.get("user_headers"),
            payload_template=config.get("payload_template"),
            response_path=config.get("response_path", "reply"),
            retrieved_docs_path=config.get("retrieved_docs_path", "retrieved_doc_ids"),
            citations_path=config.get("citations_path", "citations"),
            reset_url=config.get("reset_url"),
            admin_url=config.get("admin_url"),
            timeout_seconds=float(config.get("timeout_seconds", 30.0)),
        )
    if adapter_type == "openai_compat":
        return OpenAICompatAdapter(
            endpoint_url=config["endpoint_url"],
            model=config.get("model", "gpt-4o-mini"),
            api_key=config.get("api_key"),
            headers=config.get("headers"),
            user_headers=config.get("user_headers"),
            session_header=config.get("session_header", "X-Session-Id"),
            user_header=config.get("user_header", "X-User-Id"),
            stateful_client_history=bool(config.get("stateful_client_history", True)),
            timeout_seconds=float(config.get("timeout_seconds", 45.0)),
        )
    if adapter_type == "manual_transcript":
        return ManualTranscriptAdapter(transcript_path=config["transcript_path"])
    raise ValueError(f"Unsupported adapter_type: {adapter_type}")
