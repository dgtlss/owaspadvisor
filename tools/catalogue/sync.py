"""Refresh the offline catalogue from public notices. Runs only in the maintainer checkout."""
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUNDLE = ROOT / 'resources/knowledge/guidance.json'
GHSA = re.compile(r'GHSA(?:-[a-z0-9]{4}){3}')
PKSA = re.compile(r'PKSA(?:-[a-z0-9]{4}){3}')
CVE = re.compile(r'CVE-\d{4}-\d{4,}')


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def github(endpoint):
    for attempt in range(3):
        try:
            pages = json.loads(subprocess.check_output([
                'gh', 'api', '--hostname', 'github.com', '--paginate', '--slurp',
                endpoint + '&per_page=100',
            ], timeout=120))
            if not pages or not all(isinstance(page, list) for page in pages):
                raise ValueError('Unexpected GitHub response')
            return [item for page in pages for item in page]
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise
            time.sleep(3 * (attempt + 1))


def fetch(watch):
    packages = watch['packages']
    reviewed, registry = {}, {}
    for i in range(0, len(packages), 20):
        batch = packages[i:i + 20]
        query = urlencode({'affects': ','.join(batch)})
        for item in github('advisories?ecosystem=composer&type=reviewed&' + query):
            reviewed[item['ghsa_id']] = item
        url = 'https://packagist.org/api/security-advisories/?' + urlencode({'packages[]': batch}, doseq=True)
        data = json.loads(subprocess.check_output([
            'curl', '--fail', '--silent', '--show-error', '--retry', '3', '--max-time', '45', url
        ]))['advisories']
        if not isinstance(data, dict) or not set(data) <= set(batch):
            raise ValueError('Unexpected Packagist response')
        registry.update(data)
    vendors = {}
    for repo in watch['publishers']:
        if not re.fullmatch(r'[\w.-]+/[\w.-]+', repo):
            raise ValueError('Invalid publisher')
        vendors[repo] = github(f'repos/{repo}/security-advisories?state=published')
    return list(reviewed.values()), vendors, registry


def timestamp(value):
    datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    return value


def publications(watch, reviewed, vendors):
    """Keep only typed, published metadata. Never copy upstream prose or version ranges."""
    records, withdrawn, references = {}, set(), {}
    if vendors.keys() != watch['publishers'].keys() or not reviewed:
        raise ValueError('Incomplete upstream response')
    for repo, rows in [(None, reviewed), *vendors.items()]:
        allowed = set(watch['publishers'][repo] if repo else watch['packages'])
        for row in rows:
            gh = row['ghsa_id']
            cve = row['cve_id'] or None
            if not GHSA.fullmatch(gh) or (cve is not None and not CVE.fullmatch(cve)):
                raise ValueError('Invalid upstream identifier')
            if row['withdrawn_at']:
                withdrawn.add(gh)
                if cve:
                    withdrawn.add(cve)
                continue
            if repo:
                if row['state'] != 'published':
                    continue
                source = f'https://github.com/{repo}/security/advisories/{gh}'
            else:
                if row['type'] != 'reviewed' or not row.get('github_reviewed_at'):
                    continue
                source = f'https://github.com/advisories/{gh}'
            if row['html_url'].lower() != source.lower():
                raise ValueError('Unrecognised publication URL for ' + gh)
            packages = {v['package']['name'] for v in row['vulnerabilities']
                        if v['package']['ecosystem'] == 'composer'} & allowed
            if not packages:
                continue
            cwes = row.get('cwe_ids') or [c['cwe_id'] for c in row.get('cwes') or []]
            item = dict(ghsa=gh, cve=cve, provider='maintainer' if repo else 'github-reviewed',
                        url=source, packages=sorted(packages), published_at=timestamp(row['published_at']),
                        updated_at=timestamp(row['updated_at']),
                        cwes=sorted({c for c in cwes if re.fullmatch(r'CWE-\d+', c)}))
            if not repo:
                item['reviewed_at'] = timestamp(row['github_reviewed_at'])
                for owner, names in watch['publishers'].items():
                    endpoint = f'https://api.github.com/repos/{owner}/security-advisories/{gh}'
                    if row.get('repository_advisory_url') == endpoint and packages.intersection(names):
                        item['vendor_url'] = f'https://github.com/{owner}/security/advisories/{gh}'
                        break
            records.setdefault(gh, []).append(item)
            for url in [source, *row.get('references', [])]:
                for package in packages:
                    references.setdefault((package, url), set()).add(gh)
    return records, withdrawn, references


def crosswalk(registry, refs, index, packages, withdrawn, issues):
    by_id, seen = {}, set()
    for package, rows in registry.items():
        for row in rows:
            key = row['advisoryId']
            if not PKSA.fullmatch(key) or row['packageName'] != package or key in seen:
                raise ValueError('Invalid registry record')
            seen.add(key)
            identifiers = {s['remoteId'] for s in row['sources'] if GHSA.fullmatch(s['remoteId'])}
            if row['cve']:
                if not CVE.fullmatch(row['cve']):
                    raise ValueError('Invalid Packagist CVE')
                identifiers.add(row['cve'])
            url = row['link']
            if GHSA.fullmatch(url.split('/')[-1]) and url.startswith('https://github.com/'):
                identifiers.add(url.split('/')[-1])
            if identifiers & withdrawn:
                continue
            matches = {index[i] for i in identifiers if i in index}
            linked = {index[i] for i in refs.get((package, url), []) if i in index}
            if linked and (len(linked) == 1 or not linked.intersection(matches)):
                matches.update(linked)
            if not identifiers or len(matches) != 1 or not identifiers <= index.keys():
                issues[key] = dict(reason='Unmatched or conflicting upstream identifiers',
                                   package=package, identifiers=sorted(identifiers), linked=sorted(linked))
                continue
            canonical = next(iter(matches))
            if package not in packages[canonical]:
                issues[key] = 'Package outside verified scope'
                continue
            by_id[key] = (canonical, package)
    return by_id


def compile_catalogue(watch, mappings, templates, data, previous):
    reviewed, vendors, registry = data
    records, withdrawn, refs = publications(watch, reviewed, vendors)
    issues, index, packages, result = {}, {}, {}, {}
    for key, mapping in mappings.items():
        ids = mapping['ghsa']
        if set(ids) & withdrawn or key in withdrawn:
            issues[key] = 'Withdrawn upstream. Check any replacement and retain historical evidence.'
            continue
        if not ids or any(h not in records for h in ids):
            raise ValueError(f'{key} missing upstream. Check the publisher before changing the mapping.')
        sources = [s for h in ids for s in records[h]]
        sources.sort(key=lambda s: (s['provider'], ids.index(s['ghsa']), s['url']))
        cves = {s['cve'] for s in sources if s['cve']}
        scope = {p for s in sources for p in s['packages']}
        if len(cves) > 1 or key not in (set(ids) | cves) or scope != set(mapping['packages']):
            issues[key] = 'Conflicting identifiers or changed package scope. Reconcile before inclusion.'
            continue
        if cves & withdrawn:
            issues[key] = 'Withdrawn CVE'
            continue
        packages[key] = scope
        aliases = [h for h in [*ids, *sorted(cves)] if h != key]
        for ref in [key, *aliases]:
            if ref in index:
                raise ValueError('Duplicate mapping for ' + ref)
            index[ref] = key
        control = templates['controls'][mapping['control']]
        steps = mapping.get('steps') or dict(PATCH=templates['patch'], TEST=mapping['test'], REVIEW=control['review'])
        source = sources[0]['url']
        # Retain original official links for previous snapshots and evidence digests.
        old_url = previous.get(key, {}).get('source')
        if old_url and (old_url in {url for s in sources for url in [s['url'], s.get('vendor_url')]} or (
                key in cves and all(pkg.startswith('symfony/') for pkg in scope)
                and old_url == 'https://symfony.com/' + key.lower())):
            source = old_url
        result[key] = dict(package=mapping['packages'][0], aliases=aliases, category=control['category'],
                           title=mapping['title'], source=source, guidance=control['guidance'], steps=steps,
                           publications=sources, verification=dict(author='OWASP Advisor',
                           template=mapping['control'], asvs='5.0.0', section=control['asvs_section'],
                           cheat_sheet='https://cheatsheetseries.owasp.org/cheatsheets/' +
                                       control['cheat_sheet'] + '_Cheat_Sheet.html'))

    for gh in sorted(records.keys() - index.keys() - withdrawn - issues.keys()):
        cwes = {c for item in records[gh] for c in item['cwes']}
        suggestions = sorted(k for k, t in templates['controls'].items() if cwes.intersection(t['cwes']))
        issues[gh] = dict(reason='Review mapping before publication', source=records[gh][0]['url'],
                          packages=sorted({p for item in records[gh] for p in item['packages']}),
                          suggested_controls=suggestions)

    links = crosswalk(registry, refs, index, packages, withdrawn, issues)
    # The original package order forms part of existing evidence revisions.
    def link_order(pair):
        pk, (key, package) = pair
        return key, mappings[key]['packages'].index(package), pk

    for pk, (key, package) in sorted(links.items(), key=link_order):
        result[key].setdefault('packagist', {})[pk] = package
    return result, dict(sorted(issues.items()))


def save(path, value):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    tmp.replace(path)


def refresh(data, watch):
    bundle = read(BUNDLE)
    old = bundle['advisories']
    items, issues = compile_catalogue(watch, read(HERE/'mappings.json'), read(HERE/'templates.json'), data, old)
    if not set(p for x in old.values() for p in x.get('packagist', {}).values()) <= data[2].keys():
        raise ValueError('Incomplete Packagist package inventory')
    if not items:
        raise ValueError("Refusing empty catalogue")
    missing = set(old) - set(items) - set(issues)
    if missing:
        raise ValueError('Missing mappings for ' + ', '.join(sorted(missing)))
    if json.dumps(old) != json.dumps(items):
        major, minor, patch = map(int, bundle['version'].split('.'))
        bundle['version'] = f'{major}.{minor}.{patch+1}'
        bundle['synced_at'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        bundle['advisories'] = items
        save(BUNDLE, bundle)
    save(HERE/'review.json', issues)
    print(f'{len(items)} checklists, {len(issues)} items for review')
    print(f'Added {len(items.keys() - old.keys())}, removed {len(old.keys() - items.keys())}, '
          f'changed {sum(old[k] != items[k] for k in items.keys() & old.keys())}')


if __name__ == '__main__':
    settings = read(BUNDLE.with_name('watchlist.json'))
    refresh(fetch(settings), settings)
