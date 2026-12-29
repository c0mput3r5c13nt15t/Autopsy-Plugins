import hashlib
import unittest

import Thumbnail_Module
import samples
from autopsy_case import Context, Progress, TestCase
from org.sleuthkit.datamodel import AbstractFile, TskData


def files_below(content):
    return [c for c in content.getChildren() if isinstance(c, AbstractFile)]


class ThumbnailModuleTest(unittest.TestCase):
    def setUp(self):
        self.case = TestCase()

    def tearDown(self):
        self.case.close()

    def run_module(self, **context):
        module = Thumbnail_Module.ThumbnailIngestModule()
        module.startUp(Context(**context))
        messages = []
        module.finish = lambda files, total, problems: messages.append((files, total, problems))
        module.process(self.case.source, Progress())
        self.summary = messages[0] if messages else None
        return self.case.rows("EVTK_THUMBNAIL")

    def add_thumbs_db(self):
        return self.case.add("Thumbs.db", samples.ole([
            ("Catalog", samples.catalog([(1, u"beach.jpg", 1000000000)])),
            ("1", samples.thumbs_stream(samples.JPEG))]))

    def test_results_and_extracted_pictures(self):
        cache = self.case.add("thumbcache_96.db", samples.thumbcache(0x20, [("a1b2", samples.PNG)]))
        self.add_thumbs_db()
        rows = dict((r["source"], r) for r in self.run_module())
        self.assertEqual(sorted(rows), ["Thumbs.db", "thumbcache_96.db"])
        row = rows["thumbcache_96.db"]
        self.assertEqual(row["EVTK_CACHE_ID"], "a1b2")
        self.assertEqual(row["EVTK_DIMENSIONS"], "96 x 64")
        self.assertEqual(row["TSK_HASH_MD5"], hashlib.md5(samples.PNG).hexdigest())
        self.assertEqual(rows["Thumbs.db"]["TSK_NAME"], "beach.jpg")
        self.assertEqual(rows["Thumbs.db"]["TSK_DATETIME_MODIFIED"], 1000000000)
        picture, = files_below(cache)
        self.assertEqual((picture.getName(), picture.getId()), ("a1b2.png", row["TSK_PATH_ID"]))

    def test_extracted_picture_can_be_read_back(self):
        from jarray import zeros
        cache = self.case.add("thumbcache_96.db", samples.thumbcache(0x20, [("a1b2", samples.PNG)]))
        self.run_module()
        picture, = files_below(cache)
        content = zeros(len(samples.PNG), "b")
        self.assertEqual(picture.read(content, 0, len(content)), len(samples.PNG))
        self.assertEqual(content.tostring(), samples.PNG)

    def test_second_run_adds_nothing(self):
        cache = self.case.add("thumbcache_96.db", samples.thumbcache(0x20, [("a1b2", samples.PNG)]))
        self.run_module()
        self.assertEqual(len(self.run_module()), 1)
        self.assertEqual(len(files_below(cache)), 1)

    def test_picture_extracted_by_autopsy_is_reused(self):
        cache = self.case.add("thumbcache_96.db", samples.thumbcache(0x20, [("a1b2", samples.PNG)]))
        built_in = self.case.db.addDerivedFile("a1b2.png", "ModuleOutput/x/a1b2.png", 1, 0, 0, 0, 0, True,
                                               cache, "", "Autopsy", "", "", TskData.EncodingType.NONE)
        row, = self.run_module()
        self.assertEqual(row["TSK_PATH_ID"], built_in.getId())
        self.assertEqual(len(files_below(cache)), 1)

    def test_broken_file_is_reported_and_others_still_work(self):
        self.case.add("thumbcache_16.db", b"broken file content")
        self.add_thumbs_db()
        self.assertEqual(len(self.run_module()), 1)
        files, total, problems = self.summary
        self.assertEqual((files, total, len(problems)), (2, 1, 1))
        self.assertTrue("thumbcache_16.db" in problems[0])

    def test_index_file_is_not_a_problem(self):
        self.case.add("thumbcache_idx.db", b"IMMM" + b"\0" * 100)
        self.run_module()
        self.assertEqual(self.summary, (0, 0, []))

    def test_cancelled_job_stops(self):
        self.add_thumbs_db()
        self.assertEqual(self.run_module(cancelled=True), [])


if __name__ == "__main__":
    unittest.main()
