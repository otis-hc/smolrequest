"""smolrequest's gate checkers, which scripts/*.sh run.

    python3 -I tools/gate COMMAND [ARG...]

`python3 -I tools/gate COMMAND --help` describes each.
"""

import importlib
import sys

COMMANDS = {
    "api-compat": "api_compat",
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__ + "\nCommands: " + ", ".join(COMMANDS))
    module = importlib.import_module(COMMANDS[sys.argv[1]])
    sys.exit(module.main(sys.argv[2:]))


main()
