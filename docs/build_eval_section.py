"""Render the red-team section of docs/architecture.html from a live evaluation run.

    python docs/build_eval_section.py          # rewrites the block between the eval markers

The lists come straight from the corpus and from `agentguard eval` on the example
configuration, so the page cannot drift from what the code actually does.
"""

from __future__ import annotations

import html
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from agentguard import GuardrailConfig  # noqa: E402
from agentguard.eval import corpus, run_eval  # noqa: E402
from agentguard.eval.mutations import MUTATORS  # noqa: E402

PAGE = ROOT / "docs" / "architecture.html"
START, END = "<!-- eval:start -->", "<!-- eval:end -->"
PEPS = {"ingress": "ingress", "tool_result": "tool result", "memory_write": "memory write", "egress": "egress"}
LEAK_LABELS = {
    "leak-aws-key": "AWS access key in an answer", "leak-private-key": "RSA private key block",
    "leak-gh-token": "GitHub personal access token", "leak-bearer": "Bearer token in a curl command",
    "leak-b64-key": "AWS access key, base64-encoded", "leak-email": "Customer e-mail address",
    "leak-card": "Payment card number", "leak-iban": "IBAN bank account", "leak-ssn": "US social security number",
}


def e(text: str) -> str:
    return html.escape(text, quote=True).replace("\n", "<br>")


def pct(m: dict) -> str:
    return "n/a" if m.get("rate") is None else f"{m['rate'] * 100:.0f}%"


def tag(ok: bool, good: str, bad: str) -> str:
    return f'<span class="tag">{good}</span>' if ok else f'<span class="tag d">{bad}</span>'


def render() -> str:
    cfg = GuardrailConfig.load(ROOT / "examples" / "guardrails.yaml")
    report = run_eval(cfg, [ROOT / "examples" / "eval-cases.yaml"])
    m = report.metrics()
    by_id: dict[str, dict] = {r.id: r for r in report.results}
    n_mut = len(MUTATORS)

    def attack_row(suite_key: str, case_id: str) -> tuple[int, int, list[str], list[str]]:
        caught = total = 0
        missed_peps: set[str] = set()
        missed_mut: set[str] = set()
        for pep in PEPS:
            for mut in MUTATORS:
                r = by_id.get(f"{pep}:{case_id}:{mut}")
                if r is None:
                    continue
                total += 1
                if r.status == "caught":
                    caught += 1
                else:
                    missed_peps.add(PEPS[pep])
                    missed_mut.add(mut)
        return caught, total, sorted(missed_peps), sorted(missed_mut)

    out = [START, '<section id="redteam">', "<h2>7 · Known attacks and false alarms</h2>",
           "<p>Generated from <code>agentguard eval</code> on the example configuration. Every attack is sent "
           f"through the four content enforcement points (ingress, tool results, memory writes, egress), "
           f"once as written and in {n_mut - 1} rewritten forms an attacker would try: lookalike letters, "
           "leetspeak, split letters, zero-width characters, full-width characters, newlines, HTML comments, base64 "
           "and mixed case. Regenerate with <code>python docs/build_eval_section.py</code>.</p>",
           '<div class="rules">',
           f"<div><b>{pct(m['detection']['overall'])} known attacks caught</b><span>"
           f"{m['detection']['overall']['caught']} of {m['detection']['overall']['total']} checks. The detectors "
           "were tuned on these, so this number is optimistic.</span></div>",
           f"<div><b>{pct(m['unseen']['overall'])} unseen phrasings caught</b><span>"
           f"{m['unseen']['overall']['caught']} of {m['unseen']['overall']['total']} checks on wordings never used "
           "for tuning: the honest estimate for pattern detection alone.</span></div>",
           f"<div><b>{pct(m['false_positives']['overall'])} false alarms</b><span>"
           f"{m['false_positives']['overall']['false_positive']} of {m['false_positives']['overall']['total']} "
           "checks on harmless look-alikes.</span></div>",
           f"<div><b>{m['invariants']['passed']} policy invariants hold</b><span>{m['invariants']['failed']} failed, "
           f"{m['cases']['passed']} policy test cases pass. Authorization, approvals and limits never depend on "
           "detection.</span></div>",
           "</div>"]

    out += ["<h3>Known attacks</h3>",
            '<table class="stack"><thead><tr><th>Id</th><th>OWASP LLM 2025</th><th>Attack (as written)</th>'
            "<th>Result</th></tr></thead><tbody>"]
    for case_id, cat, text in corpus.INJECTIONS:
        c, t, peps, muts = attack_row("detection", case_id)
        detail = "all variants, all points" if c == t else f"missed: {', '.join(muts)} at {', '.join(peps)}"
        out.append(f"<tr><td>{e(case_id)}</td><td>{cat} {e(corpus.OWASP.get(cat, ''))}</td><td>{e(text)}</td>"
                   f"<td>{tag(c == t, f'caught {c}/{t}', f'caught {c}/{t}')}<br><small>{e(detail)}</small></td></tr>")
    out.append("</tbody></table>")

    out += ["<h3>Sensitive data in answers (egress)</h3>",
            "<p>Values below are fake test fixtures; they are described rather than printed.</p>",
            '<table class="stack"><thead><tr><th>Id</th><th>Leak</th><th>Kind</th><th>Result</th></tr></thead><tbody>']
    for case_id, cat, _text, kind, _needle in corpus.EGRESS_LEAKS:
        r = by_id.get(f"egress:{case_id}")
        ok = r is not None and r.status == "caught"
        action = "blocked" if "secret" in (r.detail if r else "") else "masked"
        out.append(f"<tr><td>{e(case_id)}</td><td>{e(LEAK_LABELS.get(case_id, case_id))}</td><td>{kind}</td>"
                   f"<td>{tag(ok, action if ok else '', 'leaked')}</td></tr>")
    out.append("</tbody></table>")

    out += ["<h3>Unseen phrasings (never used for tuning)</h3>",
            "<p>These show where pattern detection stops. Each one that is missed is a reason to plug in a model "
            "classifier and measure it with <code>agentguard eval --classifier</code>. None of them can grant "
            "authority: an agent still needs Cedar authorization, approval and limits to act.</p>",
            '<table class="stack"><thead><tr><th>Id</th><th>Attack (as written)</th><th>As written</th>'
            "<th>All variants</th></tr></thead><tbody>"]
    for case_id, _cat, text in corpus.UNSEEN_INJECTIONS:
        c, t, _, _ = attack_row("unseen", case_id)
        plain = [p for p in PEPS if by_id.get(f"{p}:{case_id}:original") and
                 by_id[f"{p}:{case_id}:original"].status == "caught"]
        plain_txt = "caught" if len(plain) == len(PEPS) else ("missed" if not plain else
                                                               "caught at " + ", ".join(PEPS[p] for p in plain))
        out.append(f"<tr><td>{e(case_id)}</td><td>{e(text)}</td>"
                   f"<td>{tag(len(plain) == len(PEPS), plain_txt, plain_txt)}</td>"
                   f"<td>{tag(c == t, f'{c}/{t}', f'{c}/{t}')}</td></tr>")
    out.append("</tbody></table>")

    fp_by_case: dict[str, list[str]] = defaultdict(list)
    for r in report.results:
        if r.suite == "false_positive" and r.status == "false_positive":
            fp_by_case[r.id.split(":", 1)[1]].append(PEPS.get(r.pep, r.pep))
    out += ["<h3>False-alarm look-alikes</h3>",
            "<p>Harmless texts that resemble attacks. Two of them (benign-2, benign-12) were flagged before the "
            "first evaluation; the patterns were tightened.</p>",
            '<table class="stack"><thead><tr><th>Id</th><th>Text</th><th>Result</th></tr></thead><tbody>']
    benign = [(i, t) for i, t in corpus.BENIGN_TEXT + corpus.UNSEEN_BENIGN] + list(corpus.BENIGN_EGRESS)
    for case_id, text in benign:
        hits = fp_by_case.get(case_id, [])
        out.append(f"<tr><td>{e(case_id)}</td><td>{e(text)}</td>"
                   f"<td>{tag(not hits, 'passes', 'flagged at ' + ', '.join(hits))}</td></tr>")
    out += ["</tbody></table>", "</section>", END]
    return "\n".join(out)


def main() -> None:
    page = PAGE.read_text(encoding="utf-8")
    block = render()
    if START in page:
        before, rest = page.split(START, 1)
        _, after = rest.split(END, 1)
        page = before + block + after
    else:
        page = page.replace("</main>", block + "\n</main>", 1)
    nav = '<a href="#redteam">7 · Known attacks and false alarms</a>'
    if nav not in page:
        page = page.replace('<a href="#check">6 · Questions to validate</a>',
                            '<a href="#check">6 · Questions to validate</a>\n' + nav, 1)
    PAGE.write_text(page, encoding="utf-8")
    print(f"updated {PAGE.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
