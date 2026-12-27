import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZipFile, ZipInfo

import pathport


class AuditTests(unittest.TestCase):
    def scan(self, *names, limit=240):
        report = pathport.audit(((n, "file") for n in names), limit)
        return {item['path']: item for item in report['items']}

    def test_normalization_and_case(self):
        items = self.scan('é.png', 'e\u0301.png', 'Map', 'map', 'map-2')
        self.assertEqual(items['é.png']['conflicts'][0]['path'], 'e\u0301.png')
        self.assertEqual(items['map']['conflicts'][0]['path'], 'Map')
        plans = [item['suggestion'] or item['path'] for item in items.values()]
        self.assertEqual(len(plans), len(set(map(pathport.key, plans))))
        self.assertEqual(items['map-2']['issues'], [])

    def test_implicit_parents_and_duplicate(self):
        items = self.scan('Photos/one', 'photos/two', 'a', 'a')
        self.assertTrue(items['Photos']['implicit'])
        self.assertIn('collision', items['Photos']['issues'])
        self.assertIn('parent', items['photos/two']['issues'])
        self.assertEqual(items['photos/two']['suggestion'], items['photos']['suggestion'] + '/two')
        self.assertIn('duplicate', items['a']['issues'])
        self.assertIsNone(items['a']['suggestion'])

    def test_device_and_trailing(self):
        for name in ('CON', 'con.txt', 'LPT².x', 'Com9 .old', 'AUX.log', 'Nul. '):
            item = self.scan(name)[name]
            self.assertIn('reserved', item['issues'])
            self.assertFalse(pathport.device(item['suggestion']))
        self.assertIn('invalid', self.scan('x?.txt')['x?.txt']['issues'])
        self.assertIn('trailing', self.scan('a. ')['a. ']['issues'])
        self.assertEqual(self.scan('com10')['com10']['issues'], [])

    def test_path_encoding_and_limits(self):
        self.assertEqual(pathport.units('🎈'), 2)
        self.assertIn('length', self.scan('🎈x', limit=2)['🎈x']['issues'])
        self.assertFalse(self.scan('🎈x', limit=3)['🎈x']['issues'])
        name = '稿' * 90
        item = self.scan(name)[name]
        self.assertIn('segment', item['issues'])
        self.assertTrue(pathport.fits(item['suggestion']))
        self.assertIsNone(self.scan('abcd/x', limit=4)['abcd/x']['suggestion'])

    def test_ambiguous_names(self):
        for name in ('/a', '../x', 'C:/dir/file', 'a//b', 'x\\y', 'a/../b', 'a\0b'):
            item = self.scan(name)[name]
            self.assertIn('unsafe', item['issues'])
            self.assertIsNone(item['suggestion'])


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / 'input'
        self.source.mkdir()

    def cli(self, *args):
        return subprocess.run([sys.executable, 'pathport.py', *args], capture_output=True, text=True)

    def test_scan_read_only(self):
        original = self.source / 'doc.txt'
        original.write_bytes(b'hello')
        self.assertEqual(self.cli(self.source).returncode, 0)
        outside = self.root / 'private'
        outside.mkdir()
        (outside / 'secret.txt').touch()
        (self.source / 'link').symlink_to(outside, target_is_directory=True)
        proc = self.cli(self.source, '--json')
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)['entries'], 2)
        self.assertNotIn('secret', proc.stdout)
        self.assertEqual(original.read_bytes(), b'hello')
        self.assertTrue((self.source / 'link').is_symlink())
        inside = self.source / 'review.html'
        self.assertEqual(self.cli(self.source, '--html', inside).returncode, 2)
        self.assertFalse(inside.exists())

    def test_file_and_directory_share_a_path(self):
        report = pathport.audit([('dir', 'file'), ('dir/nested', 'file')], 240)
        self.assertEqual(report['flagged'], 3)
        self.assertEqual(len({i['suggestion'] for i in report['items']}), 3)

    def test_zip_no_extraction(self):
        path = self.root / 'tricky.zip'
        with ZipFile(path, 'w') as archive, warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            archive.writestr('same', 'first')
            archive.writestr('same', 'second')
            archive.writestr('../escape', 'x')
            archive.writestr('bad</script><img>', 'x')
            link = ZipInfo('alias')
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, 'same')
        before = path.read_bytes()
        output = self.root / 'review.html'
        proc = self.cli(path, '--json', '--html', output)
        self.assertEqual(proc.returncode, 1)
        items = {item['path']: item for item in json.loads(proc.stdout)['items']}
        self.assertEqual(items['same']['copies'], 2)
        self.assertEqual(items['alias']['kind'], 'link')
        self.assertIn("unsafe", items['../escape']['issues'])
        self.assertNotIn('</script><img>', output.read_text(encoding='utf-8'))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.cli(path, '--html', output).returncode, 2)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['input', 'review.html', 'tricky.zip'])

    def test_invalid_archive(self):
        path = self.root / 'unknown.zip'
        path.write_bytes(b'not-a-zip')
        self.assertEqual(self.cli(path).returncode, 2)
