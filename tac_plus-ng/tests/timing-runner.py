#!/usr/bin/env python3

import time
import unittest


class TimingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.timings = {}

    def startTest(self, test):
        self._test_started = time.perf_counter()
        super().startTest(test)

    def stopTest(self, test):
        elapsed = time.perf_counter() - self._test_started
        self.timings[test.id()] = elapsed
        super().stopTest(test)


class TimingRunner(unittest.TextTestRunner):
    resultclass = TimingResult

    def run(self, test):
        result = super().run(test)

        self.stream.writeln("\nSlowest tests:")
        for name, elapsed in sorted(
            result.timings.items(),
            key=lambda item: item[1],
            reverse=True
        )[:30]:
            self.stream.writeln(f"{elapsed:8.2f}s  {name}")

        return result


if __name__ == "__main__":
    unittest.main(
        module=None,
        testRunner=TimingRunner,
        verbosity=2
    )
