import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from enroll import Rejected, Slots


def public(index):
    return base64.b64encode(bytes([index]) * 32).decode()


class EnrollmentTests(unittest.TestCase):
    def test_one_claim_per_code_and_ten_slots(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "codes"
            slots = Slots(root / "slots.sqlite", lambda *_: None)
            slots.issue(output)
            codes = output.read_text().splitlines()
            self.assertEqual(len(codes), 10)
            self.assertEqual(len(set(codes)), 10)
            with self.assertRaises(ValueError):
                slots.issue(root / "more")

            def compete(key):
                try:
                    return slots.redeem(codes[0], public(key))
                except Rejected as error:
                    return error.status

            with ThreadPoolExecutor(max_workers=2) as workers:
                results = list(workers.map(compete, (1, 2)))
            self.assertCountEqual(results, [1, 409])
            winner = results.index(1) + 1
            self.assertEqual(slots.redeem(codes[0], public(winner)), 1)
            with self.assertRaises(Rejected) as duplicate:
                slots.redeem(codes[1], public(winner))
            self.assertEqual(duplicate.exception.status, 409)
            for index, code in enumerate(codes[1:], start=2):
                self.assertEqual(slots.redeem(code, public(index + 1)), index)
            with self.assertRaises(Rejected) as extra:
                slots.redeem("DJ2-" + "a" * 32, public(20))
            self.assertEqual(extra.exception.status, 404)
            bindings = []
            Slots(root / "slots.sqlite", lambda *entry: bindings.append(entry)).reconcile()
            self.assertEqual(len(bindings), 10)


if __name__ == "__main__":
    unittest.main()
