import tempfile
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidTag
from vault import SAMPLES, archive, seal, open_vault, restore

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name, content in SAMPLES.items():
            p = self.root/'input'/name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        self.data = archive(self.root/'input')
        self.blob, self.backup = seal(self.data, 'fictional master password', 'fictional recovery password')

    def test_roundtrip(self):
        restore(open_vault(self.blob, 'fictional master password'), self.root/'output')
        for name, content in SAMPLES.items():
            self.assertEqual((self.root/'output'/name).read_bytes(), content)

    def test_recovery(self):
        self.assertEqual(open_vault(self.blob, 'fictional recovery password', self.backup), self.data)

    def test_wrong_password(self):
        with self.assertRaises(InvalidTag):
            open_vault(self.blob, 'wrong password')

    def test_tampering(self):
        with self.assertRaises(InvalidTag):
            open_vault(self.blob[:-1]+bytes([self.blob[-1]^1]), 'fictional master password')

    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            restore(self.data, self.root/'input')

if __name__ == '__main__':
    unittest.main()
