"""Resolve lab titles and numeric script IDs from local project metadata."""

import ast
import json
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TASKS_DIR = ROOT / "site_checker" / "tasks"
TOPIC_LINE = re.compile(r"^## (\d+)\. ")
CATALOG_LINE = re.compile(r"^- `\[(?:APPRENTICE|PRACTITIONER|EXPERT)\]` \[([^\]]*)\]\(([^)]*)\)\s*$")
LAB_ID = re.compile(r"[1-9]\d*\.[1-9]\d*")


def key(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return " ".join(text.casefold().split())


@dataclass(frozen=True)
class Lab:
    script_id: str
    name: str
    reference: str
    rule: str | None
    card: dict | None
    file: Path | None

    @property
    def label(self) -> str:
        return f"{self.script_id} — {self.name}"

    def names(self) -> tuple[str, ...]:
        names = (self.script_id, self.name, self.label)
        if self.card:
            names += (self.card["lab"], self.card["title"])
        if self.file and self.file.suffix == ".py":
            names += (self.file.name,)
        return names


def read_card(path: Path) -> dict | None:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".json":
        return json.loads(text)
    # Read the literal while listing tasks. Running the module is a separate operation.
    for node in ast.parse(text, filename=str(path)).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "TASK" for target in node.targets
        ):
            return ast.literal_eval(node.value)
    return None


def read_catalog(rules) -> list[Lab]:
    rule_by_reference = {url: rule_id for rule_id, rule in rules.items() for _, url in rule.labs}
    task_files = {}
    cards_by_name = {}
    cards_by_reference = {}
    # Python metadata takes precedence over a companion JSON card.
    paths = sorted(TASKS_DIR.glob("*.json")) + sorted(TASKS_DIR.glob("*.py"))
    for path in paths:
        if not LAB_ID.fullmatch(path.stem):
            continue
        try:
            card = read_card(path)
        except (OSError, ValueError, SyntaxError):
            continue
        if not isinstance(card, dict) or card.get("id") != path.stem or not all(
            isinstance(card.get(field), str) and card[field].strip() for field in ("lab", "title", "reference")
        ):
            continue
        task_files[path.stem] = path
        cards_by_name[key(card["lab"])] = card
        cards_by_reference[card["reference"]] = card

    labs = {}
    topic, number = 0, 0
    for line in (ROOT / "PORTSWIGGER_ALL_273_LABS.md").read_text(encoding="utf-8-sig").splitlines():
        heading = TOPIC_LINE.match(line)
        if heading:
            topic, number = int(heading[1]), 0
        entry = CATALOG_LINE.fullmatch(line)
        if not entry or not topic:
            continue
        number += 1
        name, reference = entry.groups()
        if not name or not reference:
            continue
        card = cards_by_reference.get(reference) or cards_by_name.get(key(name))
        # 1–11 are existing report blocks, which have a different order than catalog topics.
        block = topic + 100 if topic <= 11 else topic
        script_id = card["id"] if card else f"{block}.{number}"
        labs[key(name)] = Lab(script_id, name, reference, rule_by_reference.get(reference), card, task_files.get(script_id))

    known_urls = {lab.reference for lab in labs.values()}
    for name_key, card in cards_by_name.items():
        name, reference, script_id = card["lab"], card["reference"], card["id"]
        if name_key not in labs and reference not in known_urls:
            labs[name_key] = Lab(script_id, name, reference, rule_by_reference.get(reference), card, task_files.get(script_id))
    return list(labs.values())


def summarize_labs(catalog: list[Lab], pages: list[dict]) -> dict:
    evidence = defaultdict(list)
    for page in pages:
        for check in page["checks"]:
            evidence[check["rule"]].append({
                "status": check["status"], "detail": check["detail"],
                "method": page["method"], "url": page["url"], "http_status": page["http_status"],
                "response_file": page.get("response_body", {}).get("file"),
            })

    items = []
    for lab in catalog:
        results = evidence.get(lab.rule, [])
        counts = Counter(item["status"] for item in results)
        status = "MANUAL"
        if lab.rule:
            status = next((name for name in ("REVIEW", "ERROR", "PASS", "OBSERVED") if counts[name]), "SKIPPED")
        items.append({
            "id": lab.script_id, "title": lab.name, "rule": lab.rule, "status": status,
            "checks": dict(counts), "responses": results,
        })
    return {"counts": dict(Counter(item["status"] for item in items)), "items": items}


def render_lab_overview(overview: dict, url_link) -> str:
    counts = " · ".join(f"{name} {count}" for name, count in sorted(overview["counts"].items()))
    lines = ["# Результаты по лабораторным", "", counts, "",
             "Статусы относятся к полученным HTTP-ответам. REVIEW — есть признак для ручной сверки. "
             "PASS — в просмотренных данных правило замечаний не выявило.", "",
             "[Полный отчёт](report.md) · [Ручная сверка в Burp](burp.md)", ""]
    for lab in overview["items"]:
        if lab["status"] == "MANUAL":
            continue
        lines.extend([f"## {lab['id']} — {lab['title']} · {lab['status']}", ""])
        if not lab["responses"]:
            lines.append("В прогоне для правила отсутствуют ответы.")
        for item in lab["responses"]:
            code = item["http_status"] or "нет ответа"
            line = f"- {item['status']} · {item['method']} {url_link(item['url'])} · HTTP {code} · {item['detail']}"
            if item["response_file"]:
                line += f" [Ответ сервера]({item['response_file']})."
            lines.append(line)
        lines.append("")
    lines.extend(["## Ручная проверка", "", "Эти лабы требуют отдельных наблюдений и ручного разбора.", ""])
    lines.extend(f"- {lab['id']} — {lab['title']} · MANUAL" for lab in overview["items"] if lab["status"] == "MANUAL")
    return "\n".join(lines) + "\n"
