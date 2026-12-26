"""Send the selected PAM and VRF cases to their namespace runners; report the port space of the run."""

import pytest

from tactest import portspace  # the import of tactest enters the port space, before xdist starts a worker

collect_ignore = ["collide"]    # the scenarios of test_portspace.py name their nodes; -p '*.py' must not collect them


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
def pytest_collection_modifyitems(items):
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
