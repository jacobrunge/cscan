"""Score cscan findings against a Juliet test-suite folder."""

import json
import re
import sys
from pathlib import Path


def case_id(path):
    # Multi-file test cases are split, for example  --> _51a.c, _51b.c, ... and share one ID.
    return re.sub(r"[a-z]$", "", Path(path).stem)


def main():
    testcases, findings_file, cwe = sys.argv[1], sys.argv[2], int(sys.argv[3])

    cases = {case_id(p) for p in Path(testcases).rglob("*.c")}

    with open(findings_file, encoding="utf-8-sig") as f:
        findings = [x for x in json.load(f) if x["cwe"] == cwe]

    detected, false_alarms = set(), set()
    for finding in findings:
        func = (finding["enclosing_function"] or "").lower()
        if "bad" in func:
            detected.add(case_id(finding["path"]))
        elif "good" in func:
            false_alarms.add(case_id(finding["path"]))

    total = len(cases)
    print(f"CWE-{cwe}: {total} test cases")
    print(f"  detected (bad flagged):     {len(detected):5}  ({len(detected) / total:.1%})")
    print(f"  false alarm (good flagged): {len(false_alarms):5}  ({len(false_alarms) / total:.1%})")


if __name__ == "__main__":
    main()