"""Offline regression checks for the subset of D&R operators in this folder."""
from pathlib import Path
import ntpath
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1] / 'limacharlie'
RULES = {p.stem: yaml.safe_load(p.read_text(encoding='utf-8'))
         for p in ROOT.glob('*.yaml')}


def matches(rule, event):
    if 'event' in rule and event['type'] != rule['event']:
        return False
    if 'events' in rule and event['type'] not in rule['events']:
        return False
    if 'with child' in rule:
        if not event.get('child') or not matches(rule['with child'], event['child']):
            return False
    op = rule['op']
    if op == 'is windows':
        return event['windows']
    if op in ('and', 'or'):
        return (all if op == 'and' else any)(matches(r, event) for r in rule['rules'])
    value = event.get(rule['path'], '')
    if rule.get('file name'):
        value = ntpath.basename(value)
    target = rule['value']
    if not rule.get('case sensitive', True):
        value, target = value.casefold(), target.casefold()
    if op == 'is':
        return value == target
    if op == 'contains':
        return target in value
    raise ValueError(op)


def sample(image, args='', kind='NEW_PROCESS', windows=True, digest='', child=None):
    return {'event/FILE_PATH': 'C:/Lab/' + image, 'event/COMMAND_LINE': args,
            'event/HASH': digest, 'type': kind, 'windows': windows, 'child': child}


class RuleChecks(unittest.TestCase):
    def test_structure(self):
        self.assertEqual(len(RULES), 14)
        names, conditions = set(), set()
        for rule in RULES.values():
            response, = rule['respond']
            self.assertEqual(response['action'], 'report')
            self.assertIn(response['priority'], range(1, 6))
            self.assertIn(response['metadata']['level'], ('medium', 'high', 'critical'))
            self.assertRegex(response['metadata']['technique'], r'^T\d{4}(?:\.\d{3})?$')
            self.assertNotIn(response['name'], names)
            names.add(response['name'])
            serialized = yaml.safe_dump(rule['detect'])
            self.assertNotIn(serialized, conditions)
            conditions.add(serialized)
            for line in serialized.splitlines():
                if 'path: ' in line:
                    self.assertIn(line.split('path: ')[1], {
                        'event/FILE_PATH', 'event/COMMAND_LINE', 'event/HASH'})

    def test_events(self):
        # Independent, inert fields only. No process or command is executed.
        examples = [
            ('BITSAdmin', sample('bitsadmin.exe', 'https://example.invalid')),
            ('Certutil', sample('certutil.exe', '-decode')),
            ('Commonly', sample('procdump64.exe', 'lsass')),
            ('Creating', sample('schtasks.exe', '/create')),
            ('Credential', sample('dumpert.exe')),
            ('Encoded', sample('pwsh.exe', 'FromBase64String')),
            ('LSASS', sample('rundll32.exe', 'lsass')),
            ('LaZagne', sample('LAZAGNE.EXE')),
            ('LaZagne', sample('lazagne.exe', kind='EXISTING_PROCESS')),
            ('LaZagne', sample('test.exe', digest='dc06d62ee95062e714f2566c95b8edaabfd387023b1bf98a09078b84007d5268')),
            ('Netcat', sample('ncat.exe', '--exec')),
            ('Powershell', sample('powershell.exe', 'Net.Sockets.TcpClient')),
            ('Regsvr32', sample('regsvr32.exe', 'scrobj.dll')),
            ('Turning', sample('pwsh.exe', 'ExclusionPath')),
            ('Windows', sample('sc.exe', 'create')),
            ('Word', sample('excel.exe', child=sample('cmd.exe'))),
            (None, sample('app.exe', 'install all')),
            (None, sample('notlazagne.exe')),
            (None, sample('lazagne.exe', windows=False)),
            (None, sample('lazagne.exe', kind='FILE_CREATE')),
            (None, sample('pwsh.exe', 'GetStream()')),
            (None, sample('excel.exe', child=sample('notcmd.exe'))),
            (None, sample('procdump.exe', 'app')),
            (None, sample('regsvr32.exe')),
            (None, sample('notepad.exe', 'notes about lazagne')),
        ]
        for prefix, event in examples:
            with self.subTest(event=event):
                hits = [n for n, r in RULES.items() if matches(r['detect'], event)]
                if prefix:
                    self.assertEqual(len(hits), 1, hits)
                    self.assertTrue(hits[0].startswith(prefix), hits)
                else:
                    self.assertEqual(hits, [])

    def test_regsvr32(self):
        alert = RULES['Regsvr32 proxy execution']['respond'][0]
        self.assertIn('Regsvr32', alert['name'])
        self.assertEqual(alert['metadata']['technique'], 'T1218.010')


if __name__ == '__main__':
    unittest.main()
