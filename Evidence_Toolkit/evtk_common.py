"""Helpers shared by the toolkit's Autopsy modules."""
import contextlib
import os

from jarray import zeros
from java.io import File
from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.datamodel import ContentUtils
from org.sleuthkit.datamodel import BlackboardArtifact
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import TskData

LONG = BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.LONG
STRING = BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING
DATETIME = BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME


class Results(object):
    """Creates result entries and extracted files for one module run."""

    def __init__(self, module_name, folder, job_id):
        self.module_name = module_name
        self.job_id = job_id
        self.case = Case.getCurrentCase()
        self.db = self.case.getSleuthkitCase()
        self.blackboard = self.db.getBlackboard()
        self.folder = folder
        self.new_files = []

    def artifact_type(self, name, label):
        return self.blackboard.getOrAddArtifactType(
            name, label, BlackboardArtifact.Category.DATA_ARTIFACT)

    def attribute_type(self, name, value_type, label):
        return self.blackboard.getOrAddAttributeType(name, value_type, label)

    def attributes(self, pairs):
        """Builds attributes from (type, value) pairs and leaves out empty values."""
        return [BlackboardAttribute(kind, self.module_name, value)
                for kind, value in pairs if value is not None and value != ""]

    def add(self, content, artifact_type, attributes):
        return content.newDataArtifact(artifact_type, attributes)

    def post(self, artifacts):
        if artifacts:
            self.blackboard.postArtifacts(artifacts, self.module_name, self.job_id)

    def existing(self, content, artifact_type):
        """Results of this type that an earlier run already added to a file."""
        return list(content.getArtifacts(artifact_type.getTypeID()))

    def copy_to_temp(self, content):
        path = os.path.join(self.case.getTempDirectory(), "evtk_%d" % content.getId())
        ContentUtils.writeToFile(content, File(path))
        return path

    def add_file(self, parent, name, data):
        """Stores data (bytes, or an iterable of bytes) as a new file below parent."""
        relative = os.path.join(self.folder, str(parent.getId()))
        directory = os.path.join(self.case.getModuleDirectory(), relative)
        if not os.path.isdir(directory):
            os.makedirs(directory)
        with open(os.path.join(directory, name), "wb") as handle:
            for part in ([data] if isinstance(data, bytes) else data):
                handle.write(part)
            size = handle.tell()
        local = os.path.join(self.case.getModuleOutputDirectoryRelativePath(), relative, name)
        added = self.db.addDerivedFile(
            name, local, size, 0, 0, 0, 0, True, parent, "",
            self.module_name, "", "", TskData.EncodingType.NONE)
        self.new_files.append(added)
        return added

    @contextlib.contextmanager
    def temporary(self, content):
        """Path of a copy that is deleted at the end of the with block."""
        path = self.copy_to_temp(content)
        try:
            yield path
        finally:
            os.remove(path)


class ContentFile(object):
    """Lets Python read a file in the case directly, without a temporary copy."""

    def __init__(self, content):
        self.content = content
        self.size = content.getSize()
        self.position = 0

    def seek(self, offset, whence=0):
        self.position = max(0, offset + (0, self.position, self.size)[whence])

    def tell(self):
        return self.position

    def read(self, count=-1):
        left = max(0, self.size - self.position)
        count = left if count is None or count < 0 else min(count, left)
        parts = []
        while count > 0:
            chunk = zeros(min(count, 1024 * 1024), "b")
            done = self.content.read(chunk, self.position, len(chunk))
            if done <= 0:
                break
            parts.append(chunk[:done].tostring())
            self.position += done
            count -= done
        return b"".join(parts)

    def parts(self, offset, count):
        """Yields count bytes from offset in pieces, for very large files."""
        self.seek(offset)
        while count > 0:
            data = self.read(min(count, 1024 * 1024))
            if not data:
                break
            yield data
            count -= len(data)
