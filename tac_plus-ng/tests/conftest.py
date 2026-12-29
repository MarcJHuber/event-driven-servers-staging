"""Send the selected PAM and VRF cases to their namespace runners; select by program and shard; report the port space.

Each test may start only the daemon of its PROGRAM: a test that starts the other one fails.
"""

import os
import re
import tempfile

import pytest

from tactest import portspace  # the import of tactest enters the port space, before xdist starts a worker
from tactest.daemon import PROGRAMS, record_starts

collect_ignore = ["collide"]    # the scenarios of test_portspace.py name their nodes; -p '*.py' must not collect them

# worker seconds per file in one full run (2026-12); each other file counts 1 s per test
SHARD_WEIGHTS = {"test_ldapmavis.py": 2386, "test_mavis.py": 1598, "test_mavis_type_matrix.py": 1506, "test_tls.py": 899}


SHARD = pytest.StashKey()     # (K - 1, N) of --shard, or None
STARTS_FILE = pytest.StashKey()     # the file of record_starts() for this process
IN_PHASE = pytest.StashKey()        # True while a phase of the item runs


def pytest_addoption(parser):
    parser.addoption("--shard", metavar="K/N", help="run only shard K of N; each test file goes to one shard")
    parser.addoption("--program", choices=("all", *PROGRAMS), default="all",
                     help="leave out the tests of the other daemon (PROGRAM of the test or class); tests without one stay")


def pytest_configure(config):
    record_starts(None)     # pytest that a test runs: the starts of its collection are not starts of that test
    fd, config.stash[STARTS_FILE] = tempfile.mkstemp(prefix="tactest-starts-")
    os.close(fd)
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
    return getattr(item.obj, "PROGRAM", getattr(getattr(item, "cls", None), "PROGRAM", None))


def keep_program(config, items):
    """Leave out the tests of the other daemon; a test with an unknown PROGRAM stays and fails (pytest_runtest_makereport)."""
    program = config.getoption("program")
    if program == "all":
        return

    def other(item):
        programs = (program_of(item), getattr(getattr(item, "cls", None), "PROGRAM", None))
        return all(known_program(p) for p in programs) and program_of(item) not in (None, program)
    config.hook.pytest_deselected(items=[item for item in items if other(item)])
    items[:] = [item for item in items if not other(item)]


def known_program(program):
    """True for None and the names of PROGRAMS; a test can set PROGRAM to any value."""
    return program is None or (type(program) is str and program in PROGRAMS)


def phase_programs(item, when):
    """The daemons that a phase of item may start, or None for each daemon.

    The setup and teardown start and stop the daemon of the class; a namespace runner starts it in the call too.
    """
    cls = getattr(item, "cls", None)
    class_program = getattr(cls, "PROGRAM", None)
    if when != "call" and cls is not None:
        return None if class_program is None else {class_program}
    if program_of(item) is None:
        return None
    return {program_of(item), class_program} - {None}


def record_phase(item):
    """Record the daemons that the processes of a phase of item start, for pytest_runtest_makereport."""
    path = item.config.stash[STARTS_FILE]
    open(path, "w").close()
    record_starts(path)
    item.stash[IN_PHASE] = True
    try:
        yield
    finally:
        item.stash[IN_PHASE] = False
        record_starts(None)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_setup(item):
    yield from record_phase(item)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    yield from record_phase(item)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_teardown(item):
    yield from record_phase(item)


def start_problem(item, when):
    """Why the phase when of item must fail for run-tests --program, or None."""
    for program in (program_of(item), getattr(getattr(item, "cls", None), "PROGRAM", None)):
        if not known_program(program):
            text = repr(program) if type(program) is str else f"of type {type(program).__name__}"
            return f"PROGRAM {text} is not one of {PROGRAMS}" if when == "setup" else None
    with open(item.config.stash[STARTS_FILE]) as f:
        started = set(f.read().split())
    allowed = phase_programs(item, when)
    other = sorted(name for name in started if name not in allowed) if allowed is not None else []
    if not other:
        return None
    if when == "call":
        fix = "a test that starts both daemons needs PROGRAM = None on the test method" if len(started) > 1 \
            else f"mark the test with @tactest.program({other[0]!r})"
    else:
        fix = "a class that starts both daemons needs PROGRAM = None, and CONFIG = None in a DaemonTestCase" \
            if len(started) > 1 \
            else f"set PROGRAM = {other[0]!r} in the class"
    return f"the {when} of the test starts {' and '.join(sorted(started))}, not only {' or '.join(sorted(allowed))}: {fix}"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Fail a phase that started a daemon other than its PROGRAM, also when the phase skipped or failed."""
    outcome = yield
    report = outcome.get_result()
    if item.stash.get(IN_PHASE, False):     # a report of a subtest: the report of the phase follows
        return
    problem = start_problem(item, call.when)
    if problem is not None:
        if report.failed:
            report.sections.append(("run-tests --program", problem))
        else:
            report.outcome = "failed"
            report.longrepr = problem
            if hasattr(report, "wasxfail"):
                del report.wasxfail


def pytest_unconfigure(config):
    if STARTS_FILE in config.stash:
        os.unlink(config.stash[STARTS_FILE])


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
