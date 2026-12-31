"""Takes the status of every request out of the database of the WAF Comparison Project. run.py starts it inside the image of that tool.

Prints a line for each file of the dataset: the set, the file, the number of requests, and those with another status than 200, as
STATUS:NUMBER. The numbers count from 1 in the order of the file, so everybody can look up a request in the public data.
"""

import itertools
import json

import duckdb

COLUMNS = '"DataSetType", "TestName", "TestId", response_status_code, "isBlocked"'

database = duckdb.connect("results/db/waf_comparison.duckdb", read_only=True)
rows = database.execute(f"SELECT {COLUMNS} FROM waf_comparison ORDER BY ALL").fetchall()
for (kind, file), group in itertools.groupby(rows, lambda row: row[:2]):
    requests = [(number, int(status), int(is_blocked)) for *_, number, status, is_blocked in group]
    others = [[number, status, is_blocked] for number, status, is_blocked in requests if status != 200 or is_blocked]
    print(json.dumps({"set": kind, "file": file, "requests": len(requests), "others": others}, separators=(",", ":")))
