"""Run from scripts/interop/run.sh bench on macOS or Linux."""
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile

with open("artifacts.json", encoding="utf-8") as stream:
    executable = next(item["executable"] for item in map(json.loads, stream)
                      if item.get("executable") and item["target"]["name"] == "emissary_core")

count = 50000
samples = {"frostwire": [], "emissary": []}
for trial in range(5):
    for name in (samples if trial % 2 == 0 else reversed(samples)):
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen([executable, "frostwire_interop::gateway_benchmark",
                                   "--ignored", "--nocapture"], stdout=output,
                                  env=dict(os.environ, GATEWAY=name, COUNT=str(count))) as child:
                _, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
            output.seek(0)
            result = output.read().decode()
            if child.returncode:
                raise RuntimeError(result)
            elapsed = float(re.search(r"BENCH ([\d.]+)", result)[1])
            cpu = usage.ru_utime + usage.ru_stime
            rss = usage.ru_maxrss / (1048576 if sys.platform == "darwin" else 1024)
            samples[name].append((cpu, rss, count * 768 / 1048576 / elapsed))
            print(name, *samples[name][-1], flush=True)
print("Median of five runs, CPU seconds / peak RSS MiB / verified payload MiB/s")
for name, rows in samples.items():
    print(name, *(round(statistics.median(col), 3) for col in zip(*rows)))
