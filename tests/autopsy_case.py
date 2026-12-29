"""Opens a real single-user Autopsy case, without the Autopsy window.

Case.createAsCurrentCase() needs the full application, so this builds the Case
object directly and gives it a real case database and file manager.
"""
import os
import shutil
import tempfile

from java.lang import Class, Long, String
from org.sleuthkit.autopsy.casemodule import Case, CaseDetails
from org.sleuthkit.autopsy.casemodule.services import Services
from org.sleuthkit.datamodel import SleuthkitCase, TskData


def _field(name):
    field = Class.forName("org.sleuthkit.autopsy.casemodule.Case").getDeclaredField(name)
    field.setAccessible(True)
    return field


class TestCase(object):
    def __init__(self):
        self.folder = tempfile.mkdtemp()
        self.inputs = tempfile.mkdtemp()
        for name in ("Temp", "ModuleOutput"):
            os.mkdir(os.path.join(self.folder, name))
        self.db = SleuthkitCase.newCase(os.path.join(self.folder, "autopsy.db"))
        case_class = Class.forName("org.sleuthkit.autopsy.casemodule.Case")
        for constructor in case_class.getDeclaredConstructors():
            if constructor.getParameterCount() == 3:
                constructor.setAccessible(True)
                self.case = constructor.newInstance(
                    [Case.CaseType.SINGLE_USER_CASE, self.folder, CaseDetails("test")])
        _field("caseDb").set(self.case, self.db)
        _field("caseServices").set(self.case, Services(self.db))
        _field("currentCase").set(None, self.case)
        transaction = self.db.beginTransaction()
        self.source = self.db.addLocalFilesDataSource("device", "evidence", "UTC", transaction)
        transaction.commit()

    def add(self, name, data):
        path = os.path.join(self.inputs, "%d_%s" % (len(os.listdir(self.inputs)), name))
        with open(path, "wb") as handle:
            handle.write(data)
        transaction = self.db.beginTransaction()
        result = self.db.addLocalFile(name, path, len(data), 0, 0, 0, 0, True,
                                      TskData.EncodingType.NONE, self.source, transaction)
        transaction.commit()
        return result

    def rows(self, type_name):
        """All results of a type, each as {attribute name: value}."""
        blackboard = self.db.getBlackboard()
        kind = self.db.getArtifactType(type_name)
        if kind is None:
            return []
        rows = []
        for artifact in blackboard.getArtifacts(kind.getTypeID(), self.source.getId()):
            row = dict((a.getAttributeType().getTypeName(),
                        a.getValueLong() if "DATETIME" in a.getAttributeType().getTypeName()
                        or a.getAttributeType().getTypeName() == "TSK_PATH_ID"
                        else a.getValueString()) for a in artifact.getAttributes())
            row["source"] = artifact.getParent().getName()
            rows.append(row)
        return rows

    def close(self):
        _field("currentCase").set(None, None)
        self.db.close()
        shutil.rmtree(self.folder, True)
        shutil.rmtree(self.inputs, True)


class Context(object):
    def __init__(self, cancelled=False):
        self.cancelled = cancelled

    def isJobCancelled(self):
        return self.cancelled

    def getJobId(self):
        return None


class Progress(object):
    def __getattr__(self, name):
        return lambda *args: None
