import os
import tempfile
import unittest

import evtk_ole
import evtk_thumbcache
import evtk_thumbsdb
import samples


class ThumbcacheTest(unittest.TestCase):
    def read(self, data):
        handle, path = tempfile.mkstemp()
        os.write(handle, data)
        os.close(handle)
        try:
            cache = evtk_thumbcache.ThumbcacheFile(path)
            return cache, list(cache.entries())
        finally:
            os.remove(path)

    def test_every_windows_version(self):
        for version in evtk_thumbcache.VERSIONS:
            _, entries = self.read(samples.thumbcache(
                version, [("a1b2c3", samples.JPEG), ("ff00", samples.PNG)]))
            self.assertEqual([(e.cache_id, e.data) for e in entries],
                             [("a1b2c3", samples.JPEG), ("ff00", samples.PNG)], hex(version))

    def test_dimensions_only_exist_since_windows_8(self):
        self.assertEqual(self.read(samples.thumbcache(0x20, [("1", samples.PNG)]))[1][0].width, 96)
        self.assertEqual(self.read(samples.thumbcache(0x15, [("1", samples.PNG)]))[1][0].width, None)

    def test_entries_without_picture_are_counted_not_returned(self):
        cache, entries = self.read(samples.thumbcache(0x20, [("1", b""), ("2", samples.PNG)]))
        self.assertEqual([e.cache_id for e in entries], ["2"])
        self.assertEqual(cache.empty_entries, 1)

    def with_damage(self, offset):
        """Two entries, with one number in the header of the first overwritten."""
        data = samples.thumbcache(0x20, [("1", samples.PNG), ("2", samples.JPEG)])
        return self.read(data[:offset] + b"\xff\xff\xff\xff" + data[offset + 4:])

    def test_wrong_entry_size_loses_nothing(self):
        cache, entries = self.with_damage(24 + 4)
        self.assertEqual([e.cache_id for e in entries], ["1", "2"])

    def test_wrong_picture_size_does_not_hide_the_next_entry(self):
        cache, entries = self.with_damage(24 + 24)
        self.assertEqual([e.cache_id for e in entries], ["2"])
        self.assertEqual(cache.damaged_entries, 1)

    def test_other_files_are_rejected(self):
        self.assertRaises(evtk_thumbcache.ThumbcacheError, self.read, b"not a cache file")


class ThumbsDbTest(unittest.TestCase):
    def test_names_dates_and_pictures(self):
        big = b"\xff\xd8" + b"x" * 5000     # large enough to leave the mini stream
        entries = evtk_thumbsdb.read_thumbs_db(samples.ole([
            ("Catalog", samples.catalog([(1, u"beach.jpg", 1000000000), (12, u"\xfcber.png", 1100000000)])),
            ("1", samples.thumbs_stream(samples.JPEG)),
            ("21", samples.thumbs_stream(big))]))
        self.assertEqual([(e.name, e.modified, e.data) for e in entries],
                         [(u"beach.jpg", 1000000000, samples.JPEG), (u"\xfcber.png", 1100000000, big)])

    def test_newer_files_have_no_catalog(self):
        entry, = evtk_thumbsdb.read_thumbs_db(samples.ole([
            ("256_ab12", samples.thumbs_stream(samples.PNG))]))
        self.assertEqual((entry.stream, entry.name, entry.data), ("256_ab12", None, samples.PNG))

    def test_unreadable_picture_keeps_its_name(self):
        entry, = evtk_thumbsdb.read_thumbs_db(samples.ole([
            ("Catalog", samples.catalog([(1, u"old.jpg", 1000000000)])), ("1", b"\x0c\0\0\0garbage")]))
        self.assertEqual((entry.name, entry.data), (u"old.jpg", None))

    def test_other_files_are_rejected(self):
        self.assertRaises(evtk_ole.OleError, evtk_thumbsdb.read_thumbs_db, b"x" * 1000)


if __name__ == "__main__":
    unittest.main()
