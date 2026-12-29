"""Loads every ingest plugin with Autopsy's own loading code."""
import os
import re
import unittest

from java.io import File
from java.lang import Class
from org.python.util import PythonInterpreter
from org.sleuthkit.autopsy.ingest import IngestModuleFactory

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTORY = re.compile(r"^class (\w+)\(IngestModuleFactoryAdapter\)", re.M)


def find_factories():
    """Plugins sit exactly one folder deep, as in Autopsy's python_modules."""
    for folder in sorted(os.listdir(ROOT)):
        path = os.path.join(ROOT, folder)
        if folder.startswith(".") or folder == "tests" or not os.path.isdir(path):
            continue
        for name in sorted(os.listdir(path)):
            if name.endswith(".py"):
                script = os.path.join(path, name)
                with open(script) as handle:
                    for factory in FACTORY.findall(handle.read().replace("\r", "")):
                        yield script, factory


class LoadingTest(unittest.TestCase):
    def test_all_ingest_modules_load(self):
        loader = Class.forName("org.sleuthkit.autopsy.python.JythonModuleLoader")
        create, = [m for m in loader.getDeclaredMethods() if m.getName() == "createObjectFromScript"]
        create.setAccessible(True)
        interpreter = PythonInterpreter()
        names = {}
        for script, factory in find_factories():
            try:
                module = create.invoke(None, [interpreter, File(script), factory, IngestModuleFactory])
                names.setdefault(module.getModuleDisplayName(), []).append(factory)
            except BaseException as error:
                self.fail("%s: %s" % (script, error))
        self.assertTrue(len(names) > 40)
        self.assertEqual([n for n in names if len(names[n]) > 1], [], "display names must be unique")
