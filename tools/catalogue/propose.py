"""Publish a tested catalogue artifact for review from the default branch only."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

PREFIX = 'automation/advisory-catalogue'
GUIDANCE = 'resources/knowledge/guidance.json'
QUEUE = 'tools/catalogue/review.json'
INDEX = 'docs/advisories.md'
FILES = [GUIDANCE, QUEUE, INDEX]


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def github(*args):
    return run('gh', 'pr', *args, '--repo', os.environ['GITHUB_REPOSITORY'])


def index_content(text):
    return re.sub(r'^Snapshot collected [0-9-]+ UTC\.', 'Snapshot collected.', text.strip(), flags=re.MULTILINE)


def publish(base, artifact, drafts):
    bundle = json.loads((artifact / GUIDANCE).read_text())
    queue = json.loads((artifact / QUEUE).read_text())
    # A rerun may collect the same data at a different time.
    bundle.pop('synced_at', None)
    index = index_content((artifact / INDEX).read_text())
    payload = json.dumps([bundle, queue, index], sort_keys=True).encode()
    branch = PREFIX + '-' + hashlib.sha256(payload).hexdigest()[:16]
    existing = json.loads(github('list', '--base', base, '--state', 'open', '--limit', '1000',
                                 '--json', 'isCrossRepository,headRefName,url'))
    for pr in existing:
        name = pr['headRefName']
        if not pr['isCrossRepository'] and (name == PREFIX or name.startswith(PREFIX + '-')):
            return f"Existing proposal retained. [Review the open PR]({pr['url']}). The latest files are in the catalogue artifact."

    if drafts:
        previous = json.loads(github('list', '--base', base, '--head', branch, '--state', 'closed',
                                     '--json', 'isCrossRepository,url'))
        for pr in previous:
            if not pr['isCrossRepository']:
                return f"This snapshot was already proposed. [View the closed PR]({pr['url']})."

    ref = 'refs/heads/' + branch
    if run('git', 'ls-remote', '--heads', 'origin', ref):
        # A previous push can succeed even if GitHub rejects the subsequent PR request.
        run('git', 'fetch', '--depth=1', 'origin', ref)
        changed = run('git', 'diff', '--name-only', 'HEAD', 'FETCH_HEAD').splitlines()
        remote = json.loads(run('git', 'show', 'FETCH_HEAD:' + GUIDANCE))
        remote.pop('synced_at', None)
        if (set(changed) - set(FILES) or remote != bundle
                or index_content(run('git', 'show', 'FETCH_HEAD:' + INDEX)) != index
                or json.loads(run('git', 'show', 'FETCH_HEAD:' + QUEUE)) != queue):
            raise RuntimeError(f'Existing proposal branch {branch} differs. Review it manually.')
    else:
        for path in FILES:
            shutil.copyfile(artifact / path, path)
        run('git', 'add', '--', *FILES)
        if not run('git', 'diff', '--cached', '--name-only'):
            return 'No changes to propose.'
        run('git', '-c', 'user.name=github-actions[bot]', '-c',
            'user.email=41898282+github-actions[bot]@users.noreply.github.com',
            'commit', '-m', 'Refresh upstream advisory snapshot and mapping review queue', '--', *FILES)
        run('git', 'push', 'origin', 'HEAD:' + ref)

    if not drafts:
        repo = os.environ['GITHUB_REPOSITORY']
        return f'[Compare the proposed snapshot](https://github.com/{repo}/compare/{base}...{branch}?expand=1)'

    url = github('create', '--draft', '--base', base, '--head', branch,
                 '--title', 'Refresh upstream advisory catalogue',
                 '--body', f"This snapshot contains {len(bundle['advisories'])} checklists and "
                 f"{len(queue)} records in the review queue.\n\nReview source changes, withdrawals "
                 "and `tools/catalogue/review.json` before merging. New checklists require a reviewed control mapping.")
    return f'[Review the draft pull request]({url})'


if __name__ == '__main__':
    print(publish(os.environ['GITHUB_REF_NAME'], Path(os.environ['RUNNER_TEMP']) / 'catalogue',
                  os.getenv('ADVISOR_OPEN_PRS') == 'true'))
