"""Send the selected PAM and VRF cases to their namespace runners, and give each xdist worker its port block."""

import os

import pytest

_port_blocks = {}   # on the xdist controller: the port block of each live worker


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node):
    """Give the worker a port block that no live worker has, for example the block of a crashed worker."""
    free = set(range(node.workerinput["workercount"])) - set(_port_blocks.values())
    _port_blocks[node] = min(free)
    node.workerinput["tactest_port_block"] = _port_blocks[node]


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node):
    _port_blocks.pop(node, None)    # xdist reports a worker that a keyboard interrupt stopped down twice


def pytest_configure(config):
    if hasattr(config, "workerinput"):
        if "tactest_port_block" not in config.workerinput:
            raise pytest.UsageError("the xdist controller did not load %s: run pytest in %s or name that directory"
                                    % (__file__, os.path.dirname(__file__)))
        os.environ["TACTEST_PORT_BLOCK"] = str(config.workerinput["tactest_port_block"])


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
