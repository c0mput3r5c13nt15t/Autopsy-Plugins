"""Loads every ingest plugin and report module with Autopsy's own loading code."""
import os
import re
import unittest

from java.io import File
from java.lang import Class
from org.python.util import PythonInterpreter
from org.sleuthkit.autopsy.ingest import IngestModuleFactory
from org.sleuthkit.autopsy.report import GeneralReportModule

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTORY = re.compile(r"^class (\w+)\(IngestModuleFactoryAdapter\)", re.M)
REPORT = re.compile(r"^class (\w+)\(GeneralReportModuleAdapter\)", re.M)


def find_classes(pattern):
    """Plugins sit exactly one folder deep, as in Autopsy's python_modules."""
    for folder in sorted(os.listdir(ROOT)):
        path = os.path.join(ROOT, folder)
        if folder.startswith(".") or folder == "tests" or not os.path.isdir(path):
            continue
        for name in sorted(os.listdir(path)):
            if name.endswith(".py"):
                script = os.path.join(path, name)
                with open(script) as handle:
                    for factory in pattern.findall(handle.read().replace("\r", "")):
                        yield script, factory


def loading_method():
    loader = Class.forName("org.sleuthkit.autopsy.python.JythonModuleLoader")
    create, = [m for m in loader.getDeclaredMethods() if m.getName() == "createObjectFromScript"]
    create.setAccessible(True)
    return create


class LoadingTest(unittest.TestCase):
    def test_report_modules_load(self):
        found = [loading_method().invoke(None, [PythonInterpreter(), File(script), name, GeneralReportModule])
                 for script, name in find_classes(REPORT)]
        self.assertTrue("Gutachten.tex" in [module.getRelativeFilePath() for module in found])

    def test_all_ingest_modules_load(self):
        create = loading_method()
        interpreter = PythonInterpreter()
        names = {}
        for script, factory in find_classes(FACTORY):
            try:
                module = create.invoke(None, [interpreter, File(script), factory, IngestModuleFactory])
                names.setdefault(module.getModuleDisplayName(), []).append(factory)
            except BaseException as error:
                self.fail("%s: %s" % (script, error))
        self.assertTrue(len(names) > 40)
        self.assertEqual([n for n in names if len(names[n]) > 1], [], "display names must be unique")
