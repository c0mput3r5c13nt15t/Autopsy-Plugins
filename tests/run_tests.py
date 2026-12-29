import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "Evidence_Toolkit")]

names = sys.argv[1:] or sorted(f[:-3] for f in os.listdir(HERE)
                               if f.startswith("test_") and f.endswith(".py"))
suite = unittest.defaultTestLoader.loadTestsFromNames(names)
result = unittest.TextTestRunner(verbosity=2).run(suite)
os._exit(0 if result.wasSuccessful() else 1)   # Autopsy leaves threads running
