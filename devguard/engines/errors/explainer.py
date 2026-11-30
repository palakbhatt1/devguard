import os
from typing import Optional
from devguard.engines.errors.parser import parse_python_traceback, ParsedTraceback
from devguard.engines.secrets.redact import redact_secrets
from devguard.llm.base import BaseLLMClient
from devguard.llm.prompts import ERROR_EXPLAINER_SYSTEM_PROMPT, ERROR_EXPLAINER_USER_PROMPT
from devguard.llm.schemas import ErrorExplanationResult


class ErrorExplainer:
    """Error Explainer engine using traceback parsing + LLM analysis."""

    def __init__(self, llm_client: BaseLLMClient):
        self.llm_client = llm_client
        self.last_error: Optional[str] = None

    async def explain_error(
        self,
        traceback_text: str,
        provided_source_code: Optional[str] = None,
        file_path_override: Optional[str] = None,
        line_number_override: Optional[int] = None,
    ) -> ErrorExplanationResult:
        """Parse traceback and request structured LLM explanation."""
        parsed: ParsedTraceback = parse_python_traceback(
            traceback_text=traceback_text,
            provided_source_code=provided_source_code,
        )

        failing_file = file_path_override or parsed.failing_file or "unknown_file.py"
        failing_line = line_number_override or parsed.failing_line or 0
        source_code = parsed.surrounding_code or "No source code available."

        # Enhance source_code with AST semantic navigation context if local file exists
        if failing_file and failing_line and os.path.exists(failing_file):
            try:
                from devguard.engines.errors.graph import ASTNavigator
                nav = ASTNavigator()
                sem_context = nav.get_semantic_context(failing_file, failing_line)
                if sem_context and sem_context.formatted_context_block:
                    source_code = f"{source_code}\n\n{sem_context.formatted_context_block}"
            except Exception:
                pass

        # Privacy guard: redact credentials in the traceback / source before any model call
        source_code, _ = redact_secrets(str(source_code))
        traceback_text, _ = redact_secrets(traceback_text)

        # Safe template substitution without str.format() breaking on curly braces in user code
        user_prompt = (
            ERROR_EXPLAINER_USER_PROMPT
            .replace("{exception_type}", str(parsed.exception_type))
            .replace("{exception_message}", str(parsed.exception_message))
            .replace("{file_path}", str(failing_file))
            .replace("{line_number}", str(failing_line))
            .replace("{source_code}", str(source_code))
            .replace("{traceback_text}", str(traceback_text))
        )

        self.last_error = None
        offline = type(self.llm_client).__name__ == "NullLLMClient"
        for attempt in range(1 if offline else 2):  # one retry for transient errors (429/503/bad JSON)
            try:
                return await self.llm_client.generate_structured(
                    system_prompt=ERROR_EXPLAINER_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    response_model=ErrorExplanationResult,
                )
            except Exception as e:
                if not offline:
                    self.last_error = f"{type(e).__name__}: {str(e)[:160]}"
        return ErrorExplanationResult(
            exception_type=parsed.exception_type or "RuntimeError",
            summary=f"Parsed {parsed.exception_type or 'Exception'} in {failing_file} at line {failing_line}.",
            root_cause=f"Traceback indicates {parsed.exception_type}: {parsed.exception_message}.",
            suggested_fix="Inspect the failing frame line numbers and check for null pointer / missing key conditions.",
            fixed_code_snippet=None,
        )
