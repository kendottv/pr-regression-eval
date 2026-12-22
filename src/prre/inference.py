import json
import time
import threading
from contextlib import contextmanager


def context_size(c, prompt):
    need = len(prompt) + c.num_predict + 256
    if c.dynamic_num_ctx:
        for size in (2048, 4096, 8192):
            if need <= size <= c.num_ctx:
                return size
    return c.num_ctx


class ModelGate:
    """Allow overlapping calls only for the same model."""

    def __init__(self):
        self.condition = threading.Condition()
        self.limits = []
        self.model = None

    @contextmanager
    def using(self, model, limit):
        with self.condition:
            # Respect the strictest limit among overlapping scans.
            self.condition.wait_for(
                lambda: not self.limits
                or (self.model == model and len(self.limits) < min(limit, *self.limits))
            )
            self.model = model
            self.limits.append(limit)
        try:
            yield
        finally:
            with self.condition:
                self.limits.remove(limit)
                self.condition.notify_all()


gate = ModelGate()


class TruncatedResponse(Exception):
    """The last permitted generation still contained incomplete JSON."""


def generate(job, client, model, prompt, options, outer_retry=False):
    c = job.c
    cap = max(
        1,
        int(
            min(
                c.num_predict * c.retry_multiplier,
                c.max_retry_num_predict,
                options["num_ctx"] * c.retry_num_predict_ctx_ratio,
            )
        ),
    )
    options = dict(options, num_predict=cap if outer_retry else min(c.num_predict, cap))
    if c.repeat_penalty is not None:
        options["repeat_penalty"] = c.repeat_penalty
    metrics = job.metrics
    stats = metrics["inference_stats"]
    timing = metrics["timing"]
    for attempt in range(c.truncation_retries + 1):
        with gate.using(model, c.max_concurrent_llm_requests):
            with job.lock:
                job.check()
                timing["llm_calls"] += 1
                stats["num_ctx_distribution"][str(options["num_ctx"])] += 1
                stats["models_used"][model] += 1
            start = time.monotonic()
            try:
                response = client.post(
                    "/api/generate",
                    json=dict(
                        model=model,
                        stream=False,
                        format="json",
                        options=options.copy(),
                        prompt=prompt,
                    ),
                )
            finally:
                with job.lock:
                    timing["llm_total_ms"] += (time.monotonic() - start) * 1000
            data = response.raise_for_status().json()
            raw = data["response"]
            try:
                return json.loads(raw)
            except json.JSONDecodeError as error:
                truncated = (
                    data.get("done_reason") == "length"
                    or data.get("done") is False
                    or data.get("eval_count", 0) >= options["num_predict"]
                    or (
                        len(raw.strip()) > 1
                        and (
                            error.pos >= len(raw.rstrip())
                            or error.msg.startswith("Unterminated string")
                        )
                    )
                )
                if not truncated:
                    raise
                if attempt == c.truncation_retries:
                    raise TruncatedResponse from error
                options["num_predict"] = cap
                with job.lock:
                    stats["truncated_retries"] += 1
