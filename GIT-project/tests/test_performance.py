import unittest

from network_explorer.performance import nodal_delay


class NodalDelayTests(unittest.TestCase):
    def test_sum_of_four_components(self):
        # 0.0005 + 0.0010 + 0.0012 + 0.0005 = 0.0032 seconds
        self.assertAlmostEqual(nodal_delay(0.0005, 0.0010, 0.0012, 0.0005), 0.0032)

    def test_all_zero_is_valid(self):
        self.assertEqual(nodal_delay(0, 0, 0, 0), 0)

    def test_negative_component_raises(self):
        with self.assertRaises(ValueError):
            nodal_delay(0.0005, -0.001, 0.0012, 0.0005)


if __name__ == "__main__":
    unittest.main()
