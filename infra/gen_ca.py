#!/usr/bin/env python3
"""Generate ca_cert.h for all ESP32 firmware nodes from infra/certs/ca.crt."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CA = REPO_ROOT / "infra" / "certs" / "ca.crt"
DEFAULT_FW_DIRS = [
    REPO_ROOT / "firmware" / "node1_water",
    REPO_ROOT / "firmware" / "node3_dht11",
    REPO_ROOT / "firmware" / "node2_pir",
]


def main() -> int:
    ca_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CA
    pem = ca_path.read_text(encoding="utf-8").strip()
    header = (
        f"// Generated from {ca_path.name} (CN=Sensor Test CA)\n"
        f'const char CA_CERT[] = R"EOF(\n{pem}\n)EOF";\n'
    )
    for fw_dir in DEFAULT_FW_DIRS:
        out = fw_dir / "ca_cert.h"
        out.write_text(header, encoding="utf-8")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
