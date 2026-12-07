import unittest
from wallet import open_db, balance

class Base(unittest.TestCase):
    def test_new_wallet_is_empty(self):
        self.assertEqual(balance(open_db(), 1), 0)


from wallet import top_up

class TopUp(unittest.TestCase):
    def test_confirmed_top_up_credits_wallet(self):
        db = open_db()
        self.assertEqual(top_up(db, 7, 2500, 'PSK-1001'), 2500)

    def test_two_different_top_ups_add_up(self):
        db = open_db()
        top_up(db, 7, 2500, 'PSK-1001'); self.assertEqual(top_up(db, 7, 1000, 'PSK-1002'), 3500)

if __name__ == '__main__':
    unittest.main()
