from pathlib import Path

SAMPLE_LOG = """2024-01-15 03:14:22 SRC=192.168.1.105 DST=10.0.0.1 PROTO=TCP DPT=22 SYN
2024-01-15 03:14:23 SRC=192.168.1.105 DST=10.0.0.1 PROTO=TCP DPT=23 SYN
2024-01-15 03:14:24 SRC=192.168.1.105 DST=10.0.0.1 PROTO=TCP DPT=3389 SYN
2024-01-15 03:14:26 auth: FAILED LOGIN user=root from 192.168.1.105 attempts=5
2024-01-15 03:14:27 auth: FAILED LOGIN user=admin from 192.168.1.105 attempts=3
2024-01-15 03:14:29 SRC=10.0.0.55 DST=185.220.101.7 PROTO=TCP DPT=9001 ESTABLISHED bytes=89700
2024-01-15 03:15:45 kernel: possible SYN flood on port 80 from 203.0.113.42"""

def load_logs(path: str | None = None) -> str:
    if path:
        return Path(path).read_text()
    return SAMPLE_LOG
