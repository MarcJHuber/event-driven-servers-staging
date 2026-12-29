"""Print the run-tests --program value for the change of a pull request: all, tac_plus or tac_plus-ng.

A change of only tac_plus files selects tac_plus, a change of only tac_plus-ng files selects tac_plus-ng.
Each other change, and each event that is not a pull request, selects all.
"""

import os
import subprocess
import sys


def kind(path):
    """The program that a change of path can affect alone, or None."""
    if path.startswith("tac_plus/") or path == "tac_plus-ng/tests/test_tac_plus.py":
        return "tac_plus"
    # the other files in tests/ can hold the tests or the harness of both programs
    if path.startswith("tac_plus-ng/") and not path.startswith("tac_plus-ng/tests/"):
        return "tac_plus-ng"
    return None


def program(paths):
    kinds = {kind(path) for path in paths}
    if len(kinds) == 1 and None not in kinds:
        return kinds.pop()
    return "all"


def main():
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        print("all")
        return
    # actions/checkout of a pull request gives the merge commit; its first parent is the base branch
    # safe.directory: in a container job the checkout belongs to another user than the job
    out = subprocess.run(["git", "-c", "safe.directory=*", "diff", "--name-only", "HEAD^1", "HEAD"], check=True,
                         stdout=subprocess.PIPE, text=True)
    print(program(out.stdout.splitlines()))


if __name__ == "__main__":
    sys.exit(main())
