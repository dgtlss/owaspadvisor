import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sync

GH = 'GHSA-aaaa-bbbb-cccc'
NEW = 'GHSA-1111-2222-3333'
CVE = 'CVE-2025-12345'
PK = 'PKSA-aaaa-bbbb-cccc'
PACKAGE = 'sample/package'
DATE = '2025-02-03T10:00:00Z'


def publication(gh=GH):
    return dict(ghsa_id=gh, cve_id=CVE, type='reviewed', github_reviewed_at=DATE,
                html_url='https://github.com/advisories/' + gh, published_at=DATE,
                updated_at=DATE, withdrawn_at=None, cwes=[{'cwe_id': 'CWE-89'}],
                vulnerabilities=[dict(package=dict(ecosystem='composer', name=PACKAGE))],
                description='Ignored content', severity='high')


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self.watch = dict(packages=[PACKAGE], publishers={PACKAGE: [PACKAGE]})
        self.mappings = {CVE: dict(ghsa=[GH], packages=[PACKAGE], title='Query binding',
                                   control='SQL', test='Are values bound?')}
        self.controls = sync.read(sync.HERE/'templates.json')
        self.reviewed = [publication()]
        self.vendors = {PACKAGE: []}
        self.registry = {PACKAGE: [dict(packageName=PACKAGE, advisoryId=PK, cve=CVE,
                                        sources=[dict(remoteId=GH)], link='https://github.com/advisories/' + GH)]}
        self.data = (self.reviewed, self.vendors, self.registry)

    def compile(self):
        return sync.compile_catalogue(self.watch, self.mappings, self.controls, self.data, {})

    def test_metadata_only_and_package_specific_registry_links(self):
        items, queue = self.compile()
        self.assertEqual({}, queue)
        self.assertEqual({PK: PACKAGE}, items[CVE]['packagist'])
        self.assertEqual('github-reviewed', items[CVE]['publications'][0]['provider'])
        self.assertNotIn('Ignored content', json.dumps(items))
        self.assertNotIn('severity', json.dumps(items))
        self.assertNotIn('vulnerabilities', json.dumps(items))

    def test_unreviewed_or_missing_records_cannot_silently_replace_or_remove_a_mapping(self):
        for change in [dict(type='unreviewed'), dict(github_reviewed_at=None),
                       dict(html_url='https://example.org/' + GH), dict(vulnerabilities=[])]:
            self.reviewed[0] = dict(publication(), **change)
            with self.assertRaises(ValueError):
                self.compile()

    def test_only_explicitly_allowed_public_maintainer_records_are_accepted(self):
        self.reviewed[0]['type'] = 'unreviewed'
        vendor = dict(publication(), state='published',
                      html_url=f'https://github.com/{PACKAGE}/security/advisories/{GH}')
        self.vendors[PACKAGE].append(vendor)
        self.assertEqual('maintainer', self.compile()[0][CVE]['publications'][0]['provider'])
        vendor['state'] = 'draft'
        with self.assertRaises(ValueError):
            self.compile()
        vendor['state'] = 'published'
        self.watch['publishers'][PACKAGE] = ['different/package']
        with self.assertRaises(ValueError):
            self.compile()

    def test_new_records_are_proposals_only_and_withdrawals_remove_active_links(self):
        self.reviewed.append(dict(publication(NEW), cve_id=None))
        self.reviewed[0]['withdrawn_at'] = DATE
        items, queue = self.compile()
        self.assertEqual({}, items)
        self.assertIn('Withdrawn', queue[CVE])
        self.assertEqual(['SQL'], queue[NEW]['suggested_controls'])

    def test_identifier_and_package_conflicts_are_quarantined(self):
        self.registry[PACKAGE][0]['sources'] = [dict(remoteId=NEW)]
        items, queue = self.compile()
        self.assertNotIn('packagist', items[CVE])
        self.assertIn(PK, queue)
        self.mappings[CVE]['packages'].append('unknown/package')
        items, queue = self.compile()
        self.assertNotIn(CVE, items)
        self.assertIn(CVE, queue)

    def test_same_snapshot_is_byte_stable_and_network_gaps_cannot_clear_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/'guidance.json'
            sync.save(root/'mappings.json', self.mappings)
            sync.save(root/'templates.json', self.controls)
            sync.save(path, dict(version='1.0.0', questions={}, advisories={}))
            with patch.object(sync, 'HERE', root), patch.object(sync, 'BUNDLE', path):
                sync.refresh(self.data, self.watch)
                snapshot = path.read_bytes()
                sync.refresh(self.data, self.watch)
                self.assertEqual(snapshot, path.read_bytes())
                incomplete = copy.deepcopy(self.data)
                incomplete[2].clear()
                with self.assertRaises(ValueError):
                    sync.refresh(incomplete, self.watch)
                self.assertEqual(snapshot, path.read_bytes())
                self.reviewed[0]['updated_at'] = '2025-02-04T10:00:00Z'
                sync.refresh(self.data, self.watch)
                self.assertEqual('1.0.2', sync.read(path)['version'])
