"""Download the official MITRE ATT&CK Enterprise STIX bundle (~45 MB) into data/attack/."""

from __future__ import annotations

import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from threathunter.config import ATTACK_BUNDLE  # noqa: E402

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


def main() -> int:
    ATTACK_BUNDLE.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {URL} ...")
    with requests.get(URL, stream=True, timeout=120) as r:
        r.raise_for_status()
        tmp = ATTACK_BUNDLE.with_suffix(".part")
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(chunk_size=1 << 20):
                f.write(chunk)
        tmp.replace(ATTACK_BUNDLE)

    from threathunter.attack_mapper import AttackKB

    kb = AttackKB.from_stix(ATTACK_BUNDLE)
    print(f"Saved {ATTACK_BUNDLE} - ATT&CK ({kb.version}): {len(kb.active_techniques())} active techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
