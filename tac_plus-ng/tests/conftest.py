"""Send the selected PAM and VRF cases to their namespace runners."""

import pytest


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
