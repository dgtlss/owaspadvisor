import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import propose


class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.temp.name)
        self.artifact = Path('artifact')
        self.artifact.mkdir()
        self.git('init', '--quiet')
        self.git('config', 'user.name', 'Catalogue test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'commit.gpgSign', 'false')
        self.git('init', '--bare', '--quiet', 'remote.git')
        self.git('remote', 'add', 'origin', str(Path('remote.git').resolve()))
        for path in propose.FILES:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text('{}')
            (self.artifact / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, self.artifact / path)
        self.git('add', '--', *propose.FILES)
        self.git('commit', '--quiet', '-m', 'Base')
        self.base = self.git('rev-parse', 'HEAD')
        self.update(1)
        self.env = patch.dict(os.environ, GITHUB_REPOSITORY='owner/repo')
        self.env.start()
        self.addCleanup(self.env.stop)

    @staticmethod
    def git(*args):
        return propose.run('git', *args)

    def update(self, version):
        (self.artifact / propose.GUIDANCE).write_text(json.dumps({
            'version': version, 'synced_at': '2026-01-01', 'advisories': {'sample': {}},
        }))

    def test_new_draft_and_next_snapshot_with_old_branch_retained(self):
        with patch.object(propose, 'github', side_effect=['[]', '[]', 'https://example.org/1', '[]', '[]', 'https://example.org/2']) as gh:
            for number in [1, 2]:
                self.update(number)
                self.assertIn(f'https://example.org/{number}', propose.publish('main', self.artifact, True))
                args = gh.call_args.args
                self.assertEqual(('create', '--draft', '--base', 'main', '--head'), args[:5])
                self.assertTrue(args[5].startswith(propose.PREFIX + '-'))
                self.assertEqual(self.git('rev-parse', 'HEAD'), self.git('rev-parse', 'origin/' + args[5]))
        self.assertEqual(2, len(self.git('ls-remote', '--heads', 'origin').splitlines()))

    def test_no_second_pr_or_push_for_an_open_or_closed_proposal(self):
        pr = json.dumps([dict(headRefName=propose.PREFIX + '-123', isCrossRepository=False,
                              url='https://example.org/1')])
        with patch.object(propose, 'github', side_effect=[pr, '[]', pr]):
            self.assertIn('open PR', propose.publish('main', self.artifact, True))
            self.assertIn('closed PR', propose.publish('main', self.artifact, True))
        self.assertEqual('', self.git('ls-remote', '--heads', 'origin'))

    def test_retry_push_without_new_commit_or_timestamp_churn(self):
        index = self.artifact / propose.INDEX
        index.write_text('Snapshot collected 2026-01-01 UTC. Checklists')
        with patch.object(propose, 'github', return_value='[]'):
            self.assertIn('Compare', propose.publish('main', self.artifact, False))
        remote = self.git('ls-remote', '--heads', 'origin')
        self.git('checkout', '--detach', self.base)
        path = self.artifact / propose.GUIDANCE
        index.write_text('Snapshot collected 2026-01-02 UTC. Checklists')
        path.write_text(path.read_text().replace('2026-01-01', '2026-01-02'))
        with patch.object(propose, 'github', side_effect=['[]', '[]', 'https://example.org/1']):
            self.assertIn('draft', propose.publish('main', self.artifact, True))
        self.assertEqual(remote, self.git('ls-remote', '--heads', 'origin'))
        self.assertEqual(self.base, self.git('rev-parse', 'HEAD'))

    def test_cannot_overwrite_changes_on_an_existing_branch(self):
        with patch.object(propose, 'github', return_value='[]'):
            propose.publish('main', self.artifact, False)
        branch = self.git('ls-remote', '--heads', 'origin').split()[1]
        Path(propose.QUEUE).write_text('{"manual": true}')
        self.git('commit', '-am', 'Manual review')
        self.git('push', 'origin', 'HEAD:' + branch)
        remote = self.git('ls-remote', '--heads', 'origin')
        self.git('checkout', '--detach', self.base)
        with patch.object(propose, 'github', side_effect=['[]', '[]']):
            with self.assertRaisesRegex(RuntimeError, 'Review it manually'):
                propose.publish('main', self.artifact, True)
        self.assertEqual(remote, self.git('ls-remote', '--heads', 'origin'))

    def test_unchanged_snapshot_does_not_push_or_open_a_draft(self):
        (self.artifact / propose.GUIDANCE).write_text('{}')
        with patch.object(propose, 'github', side_effect=['[]', '[]']):
            self.assertIn('No changes', propose.publish('main', self.artifact, True))
        self.assertEqual('', self.git('ls-remote', '--heads', 'origin'))
