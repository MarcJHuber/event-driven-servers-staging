"""Send the selected PAM and VRF cases to their namespace runners; select by program and shard; report the port space."""

import re

import pytest

from tactest import portspace  # the import of tactest enters the port space, before xdist starts a worker

collect_ignore = ["collide"]    # the scenarios of test_portspace.py name their nodes; -p '*.py' must not collect them

# worker seconds per file in one full run (2026-12); each other file counts 1 s per test
SHARD_WEIGHTS = {"test_ldapmavis.py": 2386, "test_mavis.py": 1598, "test_mavis_type_matrix.py": 1506, "test_tls.py": 899}


SHARD = pytest.StashKey()     # (K - 1, N) of --shard, or None


def pytest_addoption(parser):
    parser.addoption("--shard", metavar="K/N", help="run only shard K of N; each test file goes to one shard")
    parser.addoption("--program", choices=("all", "tac_plus", "tac_plus-ng"), default="all",
                     help="leave out the tests of the other daemon (PROGRAM of the test or class); tests without one stay")


def pytest_configure(config):
    value = config.getoption("shard")
    config.stash[SHARD] = None
    if value is not None:
        m = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", value)
        if m is None or int(m[1]) > int(m[2]):
            raise pytest.UsageError(f"--shard {value}: use K/N with 1 <= K <= N")
        config.stash[SHARD] = (int(m[1]) - 1, int(m[2]))


def shard_of_files(counts, shards):
    """Give each file a shard: the heaviest file first, each one to the shard with the least weight."""
    weight = {path: SHARD_WEIGHTS.get(path.name, n) for path, n in counts.items()}
    load = [0] * shards
    result = {}
    for path in sorted(weight, key=lambda p: (-weight[p], str(p))):
        k = load.index(min(load))
        result[path] = k
        load[k] += weight[path]
    return result


def program_of(item):
    """The PROGRAM of the test or else of its class (DaemonTestCase); None for a test that does not set one."""
    return getattr(item.obj, "PROGRAM", None) or getattr(getattr(item, "cls", None), "PROGRAM", None)


def keep_program(config, items):
    program = config.getoption("program")
    if program == "all":
        return
    config.hook.pytest_deselected(items=[item for item in items if program_of(item) not in (None, program)])
    items[:] = [item for item in items if program_of(item) in (None, program)]


def keep_shard(config, items):
    if config.stash[SHARD] is None:
        return
    keep, shards = config.stash[SHARD]
    counts = {}
    for item in items:
        counts[item.path] = counts.get(item.path, 0) + 1
    shard = shard_of_files(counts, shards)
    config.hook.pytest_deselected(items=[item for item in items if shard[item.path] != keep])
    items[:] = [item for item in items if shard[item.path] == keep]


def pytest_report_header():
    if portspace.in_host_mode():
        return [portspace.describe(), "host mode: other programs in this network namespace can take a port of the tests"]
    return portspace.describe()


_relay = {}     # the session; "exit": the exit status of the relay, from the first check that saw it


def relay_exit():
    """The exit status of the relay, or None while it runs; the check that sees the exit also fails the session.

    pytest reads session.exitstatus after the terminal summary, so a check there still sets the exit status."""
    status = _relay.get("exit")
    if status is None:
        status = portspace.relay_status()
        if status is not None:
            _relay["exit"] = status
            session = _relay["session"]
            session.exitstatus = pytest.ExitCode.TESTS_FAILED if session.exitstatus == 0 else session.exitstatus
    return status


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session):
    _relay["session"] = session     # not at pytest_sessionstart: pytest does not call it for a conftest found late
    relay_exit()


def pytest_terminal_summary(terminalreporter):
    status = relay_exit()
    if status is not None:
        terminalreporter.write_line("the relay of the Samba DC exited with status %d during the run" % status, red=True)
        if portspace.relay_log() is not None:
            with open(portspace.relay_log(), errors="replace") as f:
                terminalreporter.write_line("its stderr (%s):\n%s" % (portspace.relay_log(), f.read()[-4000:]))


@pytest.hookimpl(hookwrapper=True)
def pytest_collection_modifyitems(config, items):
    def namespace_runner(item):
        return getattr(getattr(item, "cls", None), "namespace_runner", None)

    inner_cases = [(item, runner) for item in items if (runner := namespace_runner(item)) is not None]
    runners = {runner for _, runner in inner_cases}
    wrappers = {item.cls: item for item in items if getattr(item, "cls", None) in runners}
    if runners - wrappers.keys():
        raise pytest.UsageError("Select namespace test methods with -k, without a class or method node ID.")
    for item, runner in inner_cases:
        item.extra_keyword_matches.add(wrappers[runner].name)
    yield  # Let pytest apply its normal keyword selection to the inner cases.

    selected = {}
    for item in items:
        runner = namespace_runner(item)
        if runner is not None:
            name = f"{item.module.__name__}.{item.cls.__name__}.{item.name}"
            selected.setdefault(runner, []).append(name)

    items[:] = [item for item in items if namespace_runner(item) is None and item not in wrappers.values()]
    for runner, patterns in selected.items():
        runner.patterns = patterns
        items.append(wrappers[runner])
    keep_program(config, items)
    keep_shard(config, items)
