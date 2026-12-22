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
        self.active = 0
        self.model = None

    @contextmanager
    def using(self, model):
        with self.condition:
            self.condition.wait_for(lambda: not self.active or self.model == model)
            self.model = model
            self.active += 1
        try:
            yield
        finally:
            with self.condition:
                self.active -= 1
                self.condition.notify_all()


gate = ModelGate()


def generate(job, client, model, prompt, options):
    metrics = job.metrics
    stats = metrics["inference_stats"]
    timing = metrics["timing"]
    with gate.using(model):
        while True:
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
                    or data.get("eval_count", 0) >= job.c.num_predict
                    or (
                        len(raw.strip()) > 1
                        and (
                            error.pos >= len(raw.rstrip())
                            or error.msg.startswith("Unterminated string")
                        )
                    )
                )
                if "num_predict" not in options or not truncated:
                    raise
                options.pop("num_predict")
                with job.lock:
                    stats["truncated_retries"] += 1
