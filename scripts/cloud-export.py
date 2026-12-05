"""Seal an already sanitized export. Unknown keys are rejected, never silently retained."""

import argparse
import json
from pathlib import Path

from pydantic import ValidationError

from appsec.cloud import seal
from appsec.core import InputError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise InputError("duplicate key")
                result[key] = value
            return result

        data = json.loads(args.input.read_bytes(), object_pairs_hook=unique)
        data.pop("integrity", None)
        snapshot = seal(data)
        args.output.write_text(snapshot.model_dump_json(indent=2) + "\n")
    except (InputError, ValidationError, ValueError, OSError, AttributeError):
        parser.exit(
            2,
            "Invalid sanitized export; inspect the published schema. Input values are not logged.\n",
        )


if __name__ == "__main__":
    main()
