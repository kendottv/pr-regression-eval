import math
import os, re, stat, subprocess, time
from fnmatch import fnmatchcase
from pathlib import Path
from types import SimpleNamespace
import yaml

BLOCK = ".git .env .env.* broker_secrets.json *.pem *.key *.p12 *.pfx *.keystore *.jks id_rsa* id_dsa* id_ecdsa* id_ed25519* credentials.json service-account*.json secrets.* .npmrc .pypirc .netrc .git-credentials *.crt *.cer *.der .ssh .aws".split()
IGNORE = set(
    "node_modules venv .venv env __pycache__ dist build site-packages vendor .tox .mypy_cache .pytest_cache coverage .next".split()
)
BINARY = set(
    "png jpg jpeg gif bmp tiff webp ico avif heic mp4 mov wav mp3 ogg webm flac avi mkv woff woff2 ttf otf eot zip tar gz bz2 xz rar 7z tgz zst jar exe dll so dylib bin class pyc wasm db sqlite sqlite3 mdb pdf".split()
)


def sensitive(name, extra=()):
    return any(
        fnmatchcase(name.casefold().rstrip(" ."), p.casefold())
        for p in [*BLOCK, *extra]
    )


def protected(path, extra=()):
    return any(sensitive(n, extra) for n in Path(path).parts)


ROLES = ("security", "dependency_config", "quality", "adjudicator")


def local_model(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[\w.-]+(?::[\w.-]+)?", value)
        or re.search("cloud|remote", value, re.I)
    ):
        raise ValueError("只允許本機模型及 loopback 端點")
    return value


def config(file=None, agent_models=(), **opts):
    d = yaml.safe_load(
        Path(__file__).with_name("defaults.yaml").read_text(encoding="utf-8")
    )
    judge = d["agents"]["adjudicator"]["model"]
    llm = d.pop("llm")
    if file:
        if protected(file) or protected(Path(file).resolve()):
            raise ValueError("設定檔受保護")
        user = yaml.safe_load(Path(file).read_text(encoding="utf-8")) or {}
        llm.update(user.pop("llm", {}))
        for section in ("cache", "tiering"):
            values = user.pop(section, {})
            if not isinstance(values, dict) or values.keys() - d[section].keys():
                raise ValueError(section + " 設定無效")
            d[section].update(values)
        d.update(user)
    d.setdefault("scan_scope", "all")
    d.setdefault("diff_base", "HEAD")
    d.update(llm)
    d.update({k: v for k, v in opts.items() if v is not None})
    d["data_root"] = Path(os.getenv("PRRE_DATA_ROOT") or d["data_root"]).resolve()
    agents = d.pop("agents")
    if not isinstance(agents, dict) or set(agents) - set(ROLES):
        raise ValueError("角色設定錯誤")
    models = {}
    for role in ROLES:
        settings = agents.get(role, {})
        if not isinstance(settings, dict) or set(settings) - {"model"}:
            raise ValueError("角色模型設定錯誤")
        fallback = judge if role == "adjudicator" else d["model"]
        default = local_model(settings.get("model", fallback))
        models[role] = local_model(
            os.getenv("PRRE_AGENT_MODEL_" + role.upper(), default)
        )
    for pair in agent_models:
        role, _, model = pair.partition("=")
        if role not in ROLES:
            raise ValueError("未知角色")
        models[role] = local_model(model)
    local_model(d["model"])
    cache = d.pop("cache")
    tier = d.pop("tiering")
    c = SimpleNamespace(**d)
    c.cache_enabled = cache["enabled"]
    c.model_tiering = tier["enabled"]
    c.light_model = local_model(tier["light_model"])
    c.agent_models = models
    keep = os.getenv("PRRE_ADJUDICATOR_KEEP_ALIVE", "")
    if keep.strip():
        c.adjudicator_keep_alive = keep
    validate_options(c)

    for field in (
        "adjudication_mode",
        "adjudicator_workers",
        "adjudicator_timeout_seconds",
        "adjudicator_keep_alive",
        "adjudicator_num_ctx",
        "adjudicator_num_predict",
        "unload_specialists_before_adjudication",
        "dedup_enabled",
        "dedup_line_tolerance",
        "scan_scope",
        "diff_base",
        "static_prefilter",
        "exclude_tests",
        "exclude_noncore",
        "quality_num_predict",
        "max_findings_per_chunk",
        "prefilter_min_code_lines",
        "http_retry_backoff_seconds",
        "scan_profile",
        "dynamic_num_ctx",
        "retry_multiplier",
        "max_retry_num_predict",
        "retry_num_predict_ctx_ratio",
        "truncation_retries",
        "repeat_penalty",
        "ignore_data_logs",
        "include_patterns",
        "extra_ignore_patterns",
    ):
        d.pop(field)
    if type(c.num_predict) is not int or c.num_predict <= 0:
        raise ValueError("num_predict 必須是正整數")
    if not isinstance(c.sensitive_patterns, list) or not all(
        isinstance(v, str) for v in c.sensitive_patterns
    ):
        raise ValueError("敏感檔樣式必須為字串清單")
    if any((c.data_root / n).is_symlink() for n in ("tmp", "scans")):
        raise ValueError("資料子目錄不可使用符號連結")
    if protected(c.data_root) or not re.fullmatch(
        r"http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?/?", c.endpoint
    ):
        raise ValueError("只允許本機模型及 loopback 端點")
    for k, v in d.items():
        if k not in ("data_root", "endpoint", "model", "sensitive_patterns"):
            if (
                not isinstance(v, (float, int) if k.endswith("_seconds") else int)
                or not (0 <= v < 1e12)
                or (
                    not v
                    and k
                    not in ("chunk_retries", "chunk_overlap_lines", "hotspot_top_n")
                )
            ):
                raise ValueError("設定值無效 " + k)
    return c


def validate_options(c):
    def number(value):
        return type(value) is int or type(value) is float and math.isfinite(value)

    if c.adjudication_mode not in ("auto", "interleaved", "two_phase"):
        raise ValueError("adjudication_mode 無效")
    if not number(c.adjudicator_timeout_seconds) or c.adjudicator_timeout_seconds <= 0:
        raise ValueError("adjudicator_timeout_seconds 無效")
    keep = c.adjudicator_keep_alive
    if keep is not None and (not isinstance(keep, str) or not keep.strip()):
        raise ValueError("adjudicator_keep_alive 無效")
    for field in ("adjudicator_num_ctx", "adjudicator_num_predict"):
        value = getattr(c, field)
        if value is not None and (type(value) is not int or value <= 0):
            raise ValueError(field + " 無效")
    if c.scan_scope not in ("all", "diff") or not isinstance(c.diff_base, str):
        raise ValueError("scan_scope 或 diff_base 無效")
    if type(c.static_prefilter) is not bool and c.static_prefilter != "auto":
        raise ValueError("static_prefilter 無效")
    for field in (
        "exclude_noncore",
        "exclude_tests",
        "dedup_enabled",
        "unload_specialists_before_adjudication",
    ):
        if type(getattr(c, field)) is not bool:
            raise ValueError(field + " 必須為布林值")
    for field in (
        "quality_num_predict",
        "max_findings_per_chunk",
        "prefilter_min_code_lines",
    ):
        value = getattr(c, field)
        if type(value) is not int or value < (
            0 if field == "prefilter_min_code_lines" else 1
        ):
            raise ValueError(field + " 無效")
    if not number(c.http_retry_backoff_seconds) or c.http_retry_backoff_seconds < 0:
        raise ValueError("http_retry_backoff_seconds 無效")
    for field, low, high in (
        ("adjudicator_workers", 1, 4),
        ("dedup_line_tolerance", 0, 10),
        ("specialist_workers", 1, 3),
        ("max_concurrent_llm_requests", 1, 4),
        ("truncation_retries", 0, 2),
    ):
        value = getattr(c, field)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{field} 必須為 {low} 到 {high} 的整數")
    if type(c.max_retry_num_predict) is not int or c.max_retry_num_predict < 1:
        raise ValueError("max_retry_num_predict 必須是正整數")
    if not number(c.retry_multiplier) or c.retry_multiplier < 1:
        raise ValueError("retry_multiplier 必須是至少 1 的數字")
    if (
        not number(c.retry_num_predict_ctx_ratio)
        or not 0 < c.retry_num_predict_ctx_ratio <= 1
    ):
        raise ValueError("retry_num_predict_ctx_ratio 必須大於 0 且不超過 1")
    if c.repeat_penalty is not None and not number(c.repeat_penalty):
        raise ValueError("repeat_penalty 必須是數字或 null")
    if type(c.ignore_data_logs) is not bool:
        raise ValueError("ignore_data_logs 必須為布林值")
    for field in ("include_patterns", "extra_ignore_patterns"):
        patterns = getattr(c, field)
        if not isinstance(patterns, list) or not all(
            isinstance(x, str) for x in patterns
        ):
            raise ValueError(field + " 必須為字串清單")
    if c.scan_profile not in ("full", "fast"):
        raise ValueError("scan_profile 必須為 full 或 fast")
    if type(c.max_workers) is not int or not 1 <= c.max_workers <= 4:
        raise ValueError("max_workers 必須為 1 到 4 的整數")
    if any(
        type(v) is not bool
        for v in (c.cache_enabled, c.model_tiering, c.dynamic_num_ctx)
    ):
        raise ValueError("cache、tiering 與 dynamic_num_ctx 必須為布林值")

    c.adjudication_mode_effective = effective_mode(c)


def effective_mode(c):
    if c.adjudication_mode != "auto":
        return c.adjudication_mode
    models = {c.agent_models[r] for r in ROLES[:-1]}
    if c.model_tiering:
        models.add(c.light_model)
    return "interleaved" if models == {c.agent_models["adjudicator"]} else "two_phase"


def validate(kind, target, c):
    if kind == "github":
        if ".." in target or not re.fullmatch(
            r"https://github\.com/[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?/(?!\.git/?$)(?!\./?$)[a-zA-Z0-9_.-]+/?",
            target,
        ):
            raise ValueError("公開 GitHub 網址格式錯誤")
        return target.rstrip("/").removesuffix(".git")
    target = target.strip()
    if len(target) >= 2 and target[0] in ("'", '"') and target[0] == target[-1]:
        target = target[1:-1].strip()
    p = Path(target).resolve()
    if (
        kind != "local"
        or not target.strip()
        or protected(p, c.sensitive_patterns)
        or not p.is_dir()
        or c.data_root.is_relative_to(p)
    ):
        raise ValueError("請指定有效資料夾，資料根目錄須位於專案之外")
    return str(p)


def chunks(text, limit, overlap):
    lines = text.splitlines(True)
    i = 0
    while i < len(lines):
        if len(lines[i]) > limit:
            for off in range(0, len(lines[i]), limit):
                yield i + 1, i + 1, lines[i][off : off + limit]
            i += 1
            continue
        j = i
        size = 0
        while j < len(lines) and size + len(lines[j]) <= limit:
            size += len(lines[j])
            j += 1
        yield i + 1, j, "".join(lines[i:j])
        if j == len(lines):
            break
        k = j
        size = len(lines[j])
        while k > max(i + 1, j - overlap) and size + len(lines[k - 1]) <= limit:
            k -= 1
            size += len(lines[k])
        i = k


def reason(name, c, directory=False, link=False):
    path = name.casefold()
    *parents, n = path.split("/")
    if protected(name, c.sensitive_patterns):
        return "sensitive"
    # Traverse log directories for per-file counts and explicit inclusions.
    if not directory and not any(
        fnmatchcase(path, p.casefold()) for p in c.include_patterns
    ):
        if any(fnmatchcase(path, p.casefold()) for p in c.extra_ignore_patterns):
            return "extra_ignore"
        if c.ignore_data_logs and (
            n.endswith((".csv", ".tsv", ".log"))
            or (".log." in n and not n.endswith(".md"))
            or any(part in ("logs", "log") for part in parents)
        ):
            return "data_log"
        if c.exclude_noncore and (
            n.endswith(".svg")
            or {"migrations", "static", "assets", "public"}.intersection(parents)
            or "/alembic/versions/" in "/" + path
        ):
            return "noncore"
        if c.exclude_tests and (
            {"test", "tests", "__tests__"}.intersection(parents)
            or any(
                fnmatchcase(n, pat)
                for pat in (
                    "test_*.py",
                    "*_test.py",
                    "test_*.js",
                    "*_test.js",
                    "test_*.ts",
                    "*_test.ts",
                    "test_*.jsx",
                    "test_*.tsx",
                    "*.spec.*",
                    "*.test.*",
                )
            )
        ):
            return "test_file"
    if link:
        return "symlink"
    if directory:
        return "ignored_dir" if n in IGNORE else None
    if n.split(".")[-1] in BINARY and "." in n:
        return "binary"


def changed_files(root, ref):
    if not ref.strip():
        raise ValueError("Git 基準不可為空")
    try:
        base = git(
            root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"
        ).strip()
        records = git(
            root,
            "diff",
            "--relative",
            "--no-ext-diff",
            "--no-textconv",
            "--name-status",
            "-z",
            "-M",
            base,
            "--",
            ".",
        )
        paths = set(
            git(
                root, "ls-files", "--others", "--exclude-standard", "-z", "--", "."
            ).split("\0")
        )
        paths.discard("")
        fields = iter(records.split("\0")[:-1])
        for status in fields:
            path = next(fields)
            if status.startswith(("R", "C")):
                path = next(fields)
            if status != "D":
                paths.add(path)
        return base, paths
    except (OSError, subprocess.SubprocessError, StopIteration, ValueError) as exc:
        raise ValueError("無法取得 Git diff，請檢查 Git、儲存庫與基準版本") from exc


def inventory(root, c, check, changed=None):
    if changed is not None:
        allowed = changed | {
            parent.as_posix() for name in changed for parent in Path(name).parents
        }

    files = {}
    skips = []

    def visit(folder):
        for p in sorted(folder.iterdir()):
            check()
            key = p.relative_to(root).as_posix()
            if changed is not None and key not in allowed:
                continue
            try:
                s = p.lstat()
                directory = stat.S_ISDIR(s.st_mode)
                why = reason(
                    key,
                    c,
                    directory,
                    p.is_symlink() or getattr(p, "is_junction", lambda: False)(),
                )
                if not why and directory:
                    visit(p)
                    continue
                if not why:
                    n = p.name.lower()
                    if not stat.S_ISREG(s.st_mode) or s.st_nlink > 1:
                        why = "symlink"
                    elif s.st_size > c.max_file_bytes:
                        why = "too_large"
                    elif s.st_size > c.lockfile_bytes and (
                        n.endswith(".lock")
                        or n
                        in (
                            "package-lock.json",
                            "pnpm-lock.yaml",
                            "composer.lock",
                            "npm-shrinkwrap.json",
                        )
                    ):
                        why = "lockfile"
                    else:
                        raw = p.read_bytes()
                        if b"\0" in raw[:8192]:
                            why = "binary"
                        elif len(raw) > c.minified_bytes and (
                            n.endswith((".min.js", ".min.css", ".map"))
                            or raw.count(b"\n") <= 4
                        ):
                            why = "minified"
                        else:
                            files[key] = raw.decode("utf-8", errors="replace")
                            continue
            except OSError:
                why = "unreadable"
            skips.append(dict(path=key, reason=why))

    visit(root)
    return dict(sorted(files.items())), sorted(skips, key=lambda x: x["path"])


def git(root, *args, timeout=60, remote=False):
    env = {
        k: os.environ[k]
        for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")
        if k in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="https" if remote else "",
        GIT_NO_LAZY_FETCH="0" if remote else "1",
        HOME=os.devnull,
        GIT_LITERAL_PATHSPECS="1",
    )
    output = subprocess.check_output(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "http.followRedirects=false",
            "-c",
            "credential.helper=",
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        cwd=root,
        env=env,
        timeout=timeout,
        stderr=subprocess.DEVNULL,
    )
    return output if args[0] == "cat-file" else output.decode("utf-8", "replace")


def clone(url, root, c, check):
    root.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + c.clone_timeout_seconds

    def remaining():
        check()
        t = deadline - time.monotonic()
        if t <= 0:
            raise TimeoutError()
        return t

    git(
        root.parent,
        "clone",
        "--depth",
        str(c.git_depth),
        "--no-checkout",
        "--filter=blob:none",
        url,
        str(root),
        remote=True,
        timeout=remaining(),
    )

    def budget():
        if sum(p.lstat().st_size for p in root.rglob("*")) > c.max_clone_bytes:
            raise ValueError("clone 超過大小上限")

    budget()
    # Only materialize eligible regular files. Represent skipped names without fetching their blobs.
    written = 0
    for entry in git(root, "ls-tree", "-rz", "HEAD", timeout=remaining()).split("\0"):
        if not entry:
            continue
        meta, name = entry.split("\t", 1)
        mode, _, oid = meta.split()
        p = root / name
        if (
            "\\" in name
            or ":" in name
            or not p.resolve().is_relative_to(root)
            or ".git" in name.lower().split("/")
        ):
            raise ValueError("路徑無效")
        for parent in p.relative_to(root).parts[:-1]:
            if reason(parent, c, True):
                break
        else:
            if mode.startswith("100") and not reason(name, c):
                p.parent.mkdir(parents=True, exist_ok=True)
                data = git(
                    root, "cat-file", "blob", oid, remote=True, timeout=remaining()
                )
                written += len(data)
                if written > c.max_clone_bytes:
                    raise ValueError("clone 超過大小上限")
                p.write_bytes(data)
                continue
        yield name, mode
    budget()


def history(root, files, c, check, remote=False, counts_by_file=None):
    empty = dict(available=False, shallow=False, note="無 Git 歷史", files=[])
    if not (root / ".git").exists() or (root / ".git").is_symlink():
        return None, empty
    try:
        commit = git(root, "rev-parse", "HEAD").strip()
        shallow = git(root, "rev-parse", "--is-shallow-repository").strip() == "true"
        rows = []
        for name in files:
            check()
            data = git(
                root,
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--format=@%cI %s",
                "--numstat",
                "--",
                name,
                remote=remote,
            )
            headers = [l[1:] for l in data.splitlines() if l.startswith("@")]
            counts = re.findall(r"^(\d+)\t(\d+)\t", data, re.M)
            if headers:
                rows.append(
                    dict(
                        file=name,
                        commits=len(headers),
                        last_changed=max(h.split()[0] for h in headers),
                        added=sum(int(a) for a, b in counts),
                        deleted=sum(int(b) for a, b in counts),
                        reverts=sum(
                            h.partition(" ")[2].startswith("Revert") for h in headers
                        ),
                    )
                )
        if counts_by_file is not None:
            counts_by_file.update((x["file"], x["commits"]) for x in rows)
        rows.sort(key=lambda r: -r["commits"])
        return commit, dict(
            available=True,
            shallow=shallow,
            note="Git 歷史不完整（shallow）" if shallow else "Git 修改統計",
            files=rows[: c.hotspot_top_n],
        )
    except (OSError, subprocess.SubprocessError):
        return None, empty
