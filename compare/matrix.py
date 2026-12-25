#!/usr/bin/env python3
"""Turn the PROBE lines of the test logs into one table, a column per setup."""
import sys

rows, columns = {}, []
for name in sys.argv[1:]:
    with open(name, encoding="utf-8") as log:
        for line in log:
            if "PROBE|" not in line:
                continue
            _, setup, check, answer = line[line.index("PROBE|"):].strip().split("|")
            if setup not in columns:
                columns.append(setup)
            rows.setdefault(check, {})[setup] = answer

if not rows:
    sys.exit("no PROBE lines found, see the logs")
first = max(map(len, rows)) + 2
print("".ljust(first) + "  ".join(columns))
for check, answers in rows.items():
    cells = (answers.get(c, "-").ljust(len(c)) for c in columns)
    print((check.ljust(first) + "  ".join(cells)).rstrip())
