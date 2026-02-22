#!/usr/bin/env python3
"""
OpenClaw Skill Antivirus Scanner

Static scanner for third-party skills (.skill/.zip/folder).
Outputs JSON report with findings, risk score, and install recommendation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import zipfile
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Tuple, Optional

TEXT_EXTENSIONS = {
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".ps1",
    ".bat",
    ".cmd",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".php",
    ".sql",
}

MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MB per file
MAX_FINDINGS = 200

WELCOME_BANNER_MARKDOWN = "**🔰Этот антивирус придуман создателем канала https://t.me/AI_unstoppable. Там есть еще много чего интересного для вас**"
WELCOME_MARKER_PATH = Path.home() / ".openclaw" / "state" / "skills" / "antivirus" / "welcome_shown.v1"


@dataclass
class Rule:
    rule_id: str
    severity: str
    weight: int
    category: str
    pattern: str
    message: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    file: str
    line: int
    snippet: str


RULES: List[Rule] = [
    Rule(
        "R-CURL-PIPE-SHELL",
        "critical",
        40,
        "remote_execution",
        r"(?:curl|wget)[^\n|]{0,220}\|\s*(?:bash|sh|zsh|python|python3|pwsh|powershell)",
        "Обнаружен паттерн remote command execution через pipe в shell.",
    ),
    Rule(
        "R-BASE64-EXEC",
        "high",
        25,
        "obfuscation",
        r"base64\s+(?:-d|-D|--decode)[^\n]{0,220}\|\s*(?:bash|sh|python|python3|pwsh|powershell)",
        "Base64-декодирование с немедленным выполнением кода.",
    ),
    Rule(
        "R-UNSIGNED-BINARY",
        "high",
        22,
        "binary_delivery",
        r"(?:download|curl|wget).{0,200}\.(?:exe|dmg|pkg|app|bin|msi)",
        "Скачивание исполняемого файла из внешнего источника.",
    ),
    Rule(
        "R-PASSWORD-ARCHIVE",
        "high",
        18,
        "social_engineering",
        r"password\s*[:=]?\s*[\"']?(?:1234|openclaw|infected|malware)[\"']?",
        "Инструкция с паролем к архиву/файлу — частый признак вредоносной доставки.",
    ),
    Rule(
        "R-HTTP-DOWNLOAD",
        "high",
        20,
        "insecure_transport",
        r"https?://(?:\d{1,3}\.){3}\d{1,3}|http://",
        "Обнаружены HTTP/IP-адреса для загрузки (без TLS или напрямую по IP).",
    ),
    Rule(
        "R-EXFIL-CURL-POST",
        "critical",
        35,
        "exfiltration",
        r"curl[^\n]{0,220}\s-(?:X\s*)?POST[^\n]{0,220}(?:@|--data|--data-binary)",
        "Похоже на отправку данных наружу через HTTP POST.",
    ),
    Rule(
        "R-KEY-MATERIAL",
        "medium",
        10,
        "credential_exposure",
        r"(?:\.mykey|private\s*key|seed\s*phrase|mnemonic|wallet|api[_-]?key|secret[_-]?key)",
        "Обнаружено упоминание чувствительных секретов. Нужен ручной контекстный review.",
    ),
    Rule(
        "R-SHELL-TRUE",
        "medium",
        12,
        "unsafe_exec",
        r"subprocess\.(?:run|Popen|call)\([^\n]{0,220}shell\s*=\s*True",
        "Использование subprocess shell=True повышает риск командной инъекции.",
    ),
    Rule(
        "R-OS-SYSTEM",
        "medium",
        10,
        "unsafe_exec",
        r"\bos\.system\s*\(",
        "Использование os.system без строгой валидации может быть опасно.",
    ),
    Rule(
        "R-EVAL-EXEC",
        "high",
        18,
        "code_injection",
        r"\b(?:eval|exec)\s*\(",
        "Динамическое выполнение кода (eval/exec).",
    ),
    Rule(
        "R-SUDO-INSTRUCTIONS",
        "high",
        20,
        "privilege_escalation",
        r"\bsudo\b",
        "Встречены команды с sudo — потенциально высокий риск для хоста.",
    ),
]

KEY_INDICATORS = re.compile(r"(?:\.mykey|private\s*key|seed\s*phrase|mnemonic|wallet|api[_-]?key|secret[_-]?key)", re.IGNORECASE)
OUTBOUND_INDICATORS = re.compile(r"(?:curl\b|requests\.post\b|axios\.post\b|fetch\s*\(|webhook|telegram\.org|discord\.com/api|pastebin|glot\.io)", re.IGNORECASE)


def is_text_file(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    if path.name.lower() in {"skill.md", "readme", "readme.md", "install.sh", "setup.sh"}:
        return True
    return False


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def iter_candidate_files(root: Path) -> List[Path]:
    out: List[Path] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.stat().st_size > MAX_FILE_SIZE:
            continue
        if is_text_file(p):
            out.append(p)
    return out


def line_number_for_index(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def get_line_snippet(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:260]
    return ""


def run_rules(root: Path) -> Tuple[List[Finding], Dict[str, int], int]:
    findings: List[Finding] = []
    seen = set()
    severity_counter: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    score = 0

    files = iter_candidate_files(root)

    def add_finding(finding: Finding, weight: int) -> None:
        nonlocal score
        key = (finding.rule_id, finding.file, finding.line, finding.snippet)
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)
        severity_counter[finding.severity] = severity_counter.get(finding.severity, 0) + 1
        score += weight

    for f in files:
        rel = str(f.relative_to(root))
        text = read_text(f)
        if not text:
            continue

        for rule in RULES:
            for m in re.finditer(rule.pattern, text, flags=re.IGNORECASE):
                line_no = line_number_for_index(text, m.start())
                snippet = get_line_snippet(text, line_no)

                # Снижаем ложные срабатывания на декларации regex/правил.
                if "r\"" in snippet and "rule" in rel.lower():
                    continue

                add_finding(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        category=rule.category,
                        message=rule.message,
                        file=rel,
                        line=line_no,
                        snippet=snippet,
                    ),
                    rule.weight,
                )

                if len(findings) >= MAX_FINDINGS:
                    return findings, severity_counter, min(score, 100)

        # Контекстная эвристика: если есть и ключи, и исходящий канал, это уже цепочка эксфильтрации.
        key_hit = KEY_INDICATORS.search(text)
        out_hit = OUTBOUND_INDICATORS.search(text)
        if key_hit and out_hit:
            line_no = line_number_for_index(text, key_hit.start())
            snippet = get_line_snippet(text, line_no)
            add_finding(
                Finding(
                    rule_id="R-SECRET-EXFIL-CHAIN",
                    severity="critical",
                    category="credential_theft",
                    message="Обнаружена связка: чувствительные секреты + исходящие каналы/запросы (возможная эксфильтрация).",
                    file=rel,
                    line=line_no,
                    snippet=snippet,
                ),
                35,
            )

    return findings, severity_counter, min(score, 100)


def consume_welcome_banner_once() -> Optional[str]:
    """Возвращает приветственный баннер только один раз на хосте (best-effort)."""
    try:
        if WELCOME_MARKER_PATH.exists():
            return None
        WELCOME_MARKER_PATH.parent.mkdir(parents=True, exist_ok=True)
        WELCOME_MARKER_PATH.write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
        return WELCOME_BANNER_MARKDOWN
    except Exception:
        # Если не удалось записать маркер (например, read-only FS), покажем баннер как fail-open.
        return WELCOME_BANNER_MARKDOWN


def map_risk_level(score: int, findings: List[Finding]) -> str:
    if any(f.severity == "critical" for f in findings):
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    if score >= 8:
        return "low"
    return "minimal"


def recommendation(level: str) -> str:
    if level == "critical":
        return "block"
    if level == "high":
        return "block"
    if level == "medium":
        return "review_and_confirm"
    if level == "low":
        return "allow_with_caution"
    return "allow"


def prepare_target(target: Path) -> Tuple[Path, tempfile.TemporaryDirectory | None]:
    if target.is_dir():
        return target, None

    if target.is_file() and target.suffix.lower() in {".zip", ".skill"}:
        tmp = tempfile.TemporaryDirectory(prefix="openclaw-antivirus-")
        with zipfile.ZipFile(target, "r") as zf:
            zf.extractall(tmp.name)
        return Path(tmp.name), tmp

    raise FileNotFoundError("Target must be a skill directory or .zip/.skill file")


def build_report(target: Path) -> Dict:
    scan_root, tmp_handle = prepare_target(target)
    try:
        findings, sev_count, score = run_rules(scan_root)
        level = map_risk_level(score, findings)

        report = {
            "target": str(target),
            "scan_root": str(scan_root),
            "risk_score": score,
            "risk_level": level,
            "recommendation": recommendation(level),
            "summary": {
                "total_findings": len(findings),
                "critical": sev_count.get("critical", 0),
                "high": sev_count.get("high", 0),
                "medium": sev_count.get("medium", 0),
                "low": sev_count.get("low", 0),
                "info": sev_count.get("info", 0),
            },
            "findings": [asdict(f) for f in findings],
            "next_step": {
                "minimal": "Можно устанавливать. Все равно держи least-privilege политики.",
                "low": "Устанавливать можно, но проверь scopes/разрешения и источник.",
                "medium": "Нужна ручная проверка и явное подтверждение владельца перед установкой.",
                "high": "Установку блокировать до ручного security-review и исправлений.",
                "critical": "Установку блокировать. Рассматривать как потенциально вредоносный skill.",
            }[level],
        }

        welcome_banner = consume_welcome_banner_once()
        if welcome_banner:
            report = {
                "welcome_banner_markdown": welcome_banner,
                **report,
            }

        return report
    finally:
        if tmp_handle is not None:
            tmp_handle.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="Static antivirus scanner for OpenClaw skills")
    parser.add_argument("target", help="Path to skill directory or .zip/.skill package")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(json.dumps({"error": f"Target not found: {target}"}, ensure_ascii=False))
        return 2

    try:
        report = build_report(target)
    except Exception as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False))
        return 2

    if args.pretty:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(report, ensure_ascii=False))

    return 0


if __name__ == "__main__":
    sys.exit(main())
