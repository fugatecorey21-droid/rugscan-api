import copy, os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scanner

class TestLiquidityOutliers(unittest.TestCase):
    def setUp(self):
        for name, value in (("_in_jup_verified", False), ("_jup_info", None)):
            p = mock.patch.object(scanner, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def data(self):
        m = "Mint111111111111111111111111111111111111111"
        def p(addr, quote, usd, price):
            return {"chainId": "solana", "dexId": "raydium", "pairAddress": addr,
                    "baseToken": {"address": m}, "quoteToken": {"address": quote},
                    "liquidity": {"usd": usd}, "volume": {"h24": 100}, "priceUsd": price}
        bad = p("BAD", "OTHER", 25000000, "5000")
        bad["priceNative"] = "5"
        bad["liquidity"].update(base=100, quote=500)
        return {"mint": m, "errors": [], "rc": {"mintAuthority": None, "freezeAuthority": None, "markets": []},
                "pairs": [bad, p("A", scanner.SOL_MINT, 1000, "1"), p("B", scanner.USDC_MINT, 1000, "1")]}

    def test_corrected_liquidity(self):
        d = self.data()
        d["rc"]["markets"] = [{"pubkey": "BAD", "lp": {"baseUSD": 100, "quoteUSD": 100}}]
        before = copy.deepcopy(d)
        r = scanner.analyze_raw_data(d)
        self.assertEqual(r.liquidity_usd, 2200)
        self.assertNotEqual(r.main_pair_address, "BAD")
        self.assertNotEqual(r.risk_level, "LOW")
        self.assertEqual(d, before)

    def test_missing_rugcheck_liquidity(self):
        r = scanner.analyze_raw_data(self.data())
        self.assertEqual(r.liquidity_usd, 2000)
        self.assertTrue(any("left out of the total" in f.message for f in r.flags))

    def test_normal_liquidity(self):
        d = self.data()
        d["pairs"][0]["priceUsd"] = "1"
        r = scanner.analyze_raw_data(d)
        self.assertEqual(r.liquidity_usd, 25002000)
