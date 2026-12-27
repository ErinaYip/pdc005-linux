#!/usr/bin/env python3
"""用 PDC005_Config 的 vectors.json 校验协议实现。"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import pdc005 as P  # noqa: E402


def vectors_path():
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(here, "..", "PDC005_Config", "app", "src", "test", "resources", "vectors.json"),
        os.path.join(here, "vectors.json"),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    raise FileNotFoundError("找不到 vectors.json")


class ProtocolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(vectors_path(), encoding="utf-8") as fh:
            cls.v = json.load(fh)

    def test_frames(self):
        for o in self.v["frames"]:
            f = P.make_frame(o["cmd"], bytes(o["data"]), o["reply"], o["t"])
            self.assertEqual(o["hex"], P.hex_bytes(f), o)
            p = P.parse_frame(f)
            self.assertIsNotNone(p)
            self.assertEqual(o["cmd"], p.cmd)
            bad = bytearray(f)
            bad[30] = (bad[30] + 1) & 0xFF
            self.assertIsNone(P.parse_frame(bytes(bad)))

    def test_cfg(self):
        for o in self.v["cfgs"]:
            c = o["c"]
            cfg = P.Cfg(c["mode"], c["emark"], c["epr"], c["mV"], c["mA"])
            b = P.enc_cfg(cfg)
            self.assertEqual(o["hex"], P.hex_bytes(b))
            self.assertEqual(cfg, P.dec_cfg(b))

    def test_pdos(self):
        for o in self.v["pdos"]:
            d = o["d"]
            k = P.parse_pdo(o["p"])
            msg = f"p={o['p'] & 0xffffffff:08x}"
            self.assertEqual(d["type"], k.type, msg)
            self.assertEqual(d["lo"], k.lo, msg)
            self.assertEqual(d["hi"], k.hi, msg)
            self.assertEqual(d["v"], k.v, msg)
            self.assertEqual(d["i"], k.i, msg)
            for fld in ("ma", "mw", "i15", "i20"):
                self.assertEqual(d.get(fld), getattr(k, fld), msg)

    def test_covers(self):
        for o in self.v["covers"]:
            self.assertEqual(o["k"], P.covers(P.parse_pdo(o["p"]), o["mv"], o["ma"]), o)

    def test_norm(self):
        for o in self.v["norms"]:
            r = o["r"]
            f = o["f"]
            n = P.norm_cfg(P.Cfg(f["mode"], f["emark"], f["epr"], f["mV"], f["mA"]))
            c = r["c"]
            msg = str(o)
            self.assertEqual(
                P.Cfg(c["mode"], c["emark"], c["epr"], c["mV"], c["mA"]),
                P.Cfg(n.c.mode, n.c.emark, n.c.epr, n.c.mV, n.c.mA), msg)
            self.assertEqual(r["err"], n.err, msg)
            self.assertEqual(r["lockE"], n.lock_e, msg)
            self.assertEqual(r["lockP"], n.lock_p, msg)
            self.assertEqual(r["notes"], n.notes, msg)

    def test_format(self):
        for o in self.v["fmt"]:
            self.assertEqual(o["fV"], P.fmt_v(o["v"]), o)
            self.assertEqual(o["fA"], P.fmt_a(o["v"]), o)
            self.assertEqual(o["fW"], P.fmt_w(o["v"]), o)

    def test_caps(self):
        for o in self.v["caps"]:
            raw = bytes.fromhex(o["hex"].replace(" ", ""))
            c = P.dec_caps(raw)
            r = o["r"]
            self.assertEqual(r["ok"], c.ok, o)
            self.assertEqual([x & 0xFFFFFFFF for x in r["spr"]], c.spr, o)
            self.assertEqual([x & 0xFFFFFFFF for x in r["epr"]], c.epr, o)

    def test_sbox(self):
        self.assertEqual(self.v["sbox"], P.hex_bytes(P.SBOX))


if __name__ == "__main__":
    unittest.main(verbosity=2)
