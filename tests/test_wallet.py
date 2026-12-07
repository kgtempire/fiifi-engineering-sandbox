import unittest
from wallet import open_db, balance

class Base(unittest.TestCase):
    def test_new_wallet_is_empty(self):
        self.assertEqual(balance(open_db(), 1), 0)

if __name__ == '__main__':
    unittest.main()
