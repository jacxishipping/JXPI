"""Retrieve a bounded task context via the installed local engine."""

import argparse
import json

from jxpi.config import Settings
from jxpi.service import Service

parser = argparse.ArgumentParser(description="Query local JXPI project context")
parser.add_argument("repository")
parser.add_argument("task")
parser.add_argument("--max-chars", type=int, default=16000)
args = parser.parse_args()
print(
    json.dumps(
        Service(Settings.load()).context(args.repository, args.task, args.max_chars), indent=2
    )
)
