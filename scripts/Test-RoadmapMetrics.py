"""Exercise the actual aggregator with synthetic process counters only."""
from pathlib import Path
import runpy
import unittest

aggregate = runpy.run_path(str(Path(__file__).with_name("Measure-Roadmap.py")))["aggregate"]


def row(t, mb, cpu, switches):
    return t, {1: ("carbonvpn.exe", mb * 1048576, cpu, switches)}


class RoadmapMetricsTests(unittest.TestCase):
    def test_long_sampling_gap_preserves_peak_cpu_and_switches(self):
        samples = [row(0, 51, 0, 0), row(1, 52, .02, 10), row(11, 950, 9.82, 110)]
        result = aggregate(samples)
        self.assertEqual((11, 2, 2), (result["seconds"], result["samples"], result["memorySamples"]))
        self.assertEqual((950, 950), (result["peakMiB"], result["p95MiB"]))
        self.assertEqual((10, 1), (result["maxIntervalSeconds"], result["gapsOver2s"]))
        self.assertEqual(round(9820 / 11, 2), result["cpuMsPerSec"])
        self.assertEqual(10, result["switchesPerSec"])
        self.assertEqual(result["cpuMsPerSec"], result["cpuByRole"]["client"])

    def test_interval_boundary_and_out_of_order_samples(self):
        samples = [row(0, 51, 0, 0), row(2, 52, .02, 10)]
        self.assertEqual(0, aggregate(samples)["gapsOver2s"])
        with self.assertRaisesRegex(ValueError, "Non-monotonic"):
            aggregate(samples[::-1])


if __name__ == "__main__":
    unittest.main()
