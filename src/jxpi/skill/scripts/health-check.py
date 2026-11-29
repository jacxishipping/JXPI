"""Check JXPI without requiring the MCP connection."""

import json
import sys

try:
    from jxpi.audit import doctor
    from jxpi.config import Settings
    from jxpi.db import Database

    result = doctor(Database(Settings.load()))
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["integrity"]["ok"] else 1)
except Exception as exc:
    print(
        json.dumps(
            {
                "ok": False,
                "error": type(exc).__name__,
                "message": "Use the Python environment where JXPI is installed; run jxpi doctor",
            }
        )
    )
    sys.exit(1)
