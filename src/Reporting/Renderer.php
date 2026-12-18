<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Status;

final class Renderer
{
    public const FORMATS = ['console', 'json', 'sarif', 'junit', 'html'];

    public function render(array $report, string $format): string
    {
        return match ($format) {
            'json' => $this->json($report),
            'sarif' => $this->sarif($report),
            'junit' => $this->junit($report),
            'html' => view('owaspadvisor::report', compact('report'))->render(),
            'console' => $this->console($report),
            default => throw new \InvalidArgumentException('Unsupported format.')
        };
    }

    private function json(array $data): string
    {
        return json_encode($data, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    private function console(array $r): string
    {
        $c = $r['coverage'];
        $score = $r['score'] ?? '—';
        $lines = [
            'OWASP ADVISOR   /   '.$r['application'].'   /   '.$r['environment'],
            "Score $score / 100   Grade {$r['grade']}   Coverage {$c['evaluated']}/{$c['total']}",
        ];
        if (isset($r['comparison']['delta'])) {
            $lines[] = sprintf('Change %+d   Introduced %d   No longer observed %d', $r['comparison']['delta'], count($r['comparison']['introduced']), count($r['comparison']['resolved']));
        }
        if (isset($r['assessment'])) {
            $a = $r['assessment'];
            $lines[] = 'Advisor maturity '.$a['maturity']['level'].' · '.$a['maturity']['label'].'   ASVS L'.$a['level'].' · '.$a['asvs_summary']['total'].' requirements';
            if ($a['warden']) {
                $lines[] = 'Warden gate '.($a['warden']['gate'] ?? 'not supplied').' · '.count($a['warden']['findings']).' findings · '.(implode(', ', $a['warden']['limitations']) ?: 'reported audits only');
                foreach ($a['warden']['findings'] as $item) {
                    $lines[] = $item['category'].'   '.$item['id'].'   '.$item['severity'];
                }
            }
        }
        $width = 30;
        $filled = (int) round(($r['score'] ?? 0) * $width / 100);
        $lines[] = str_repeat('█', $filled).str_repeat('░', $width - $filled);
        $lines[] = implode('   ', array_map(fn ($level, $n) => "$n $level", array_keys($r['severity']), $r['severity']));
        foreach ($r['counts'] as $name => $count) {
            $lines[] = "$name  $count";
        }
        foreach ($r['categories'] as $cat => $value) {
            $lines[] = $cat.'  '.Rule::CATEGORIES[$cat].'  '.($value === null ? '—' : "$value%");
        }
        foreach ($r['expired'] as $ignore) {
            $lines[] = 'Expired exception '.$ignore['rule'];
        }
        $lines[] = 'Resolved against baseline '.count($r['resolved']);
        foreach ($r['findings'] as $f) {
            if (in_array($f['status'], ['pass', 'skipped'])) {
                continue;
            }
            $lines[] = "\n".strtoupper($f['status'])."  {$f['id']}  {$f['severity']}  {$f['title']}".($f['suppressed'] ? ' [suppressed]' : ($f['new'] && ($r['baseline_loaded'] ?? false) ? ' [new]' : ''));
            $lines[] = trim(($f['path'] ?? '').($f['line'] ? ':'.$f['line'] : '').'  '.$f['message']);
            $lines[] = '  '.$f['fix'];
        }

        return implode("\n", $lines);
    }

    private function sarif(array $r): string
    {
        $results = [];
        $rules = [];
        foreach ($r['findings'] as $f) {
            if ($f['suppressed'] || ! in_array($f['status'], ['fail', 'warning', 'error'])) {
                continue;
            }
            $id = $f['id'];
            $rules[$id] = [
                'id' => $id,
                'shortDescription' => ['text' => $f['title']],
                'help' => ['text' => $f['fix']],
                'helpUri' => $f['references'][0],
            ];
            $item = [
                'ruleId' => $id,
                'level' => $f['status'] === 'warning' ? 'warning' : 'error',
                'message' => ['text' => $f['message'].' '.$f['fix']],
                'partialFingerprints' => ['owaspAdvisor/v1' => $f['fingerprint']],
            ];
            if ($f['path']) {
                $location = ['artifactLocation' => ['uri' => implode('/', array_map('rawurlencode', explode('/', $f['path'])))]];
                if ($f['line']) {
                    $location['region'] = ['startLine' => max(1, $f['line'])];
                }
                $item['locations'] = [['physicalLocation' => $location]];
            }
            $results[] = $item;
        }

        return $this->json([
            'version' => '2.1.0',
            'runs' => [[
                'tool' => ['driver' => ['name' => 'OWASP Advisor', 'rules' => array_values($rules)]],
                'results' => $results,
            ]],
        ]);
    }

    private function junit(array $r): string
    {
        $xml = new \SimpleXMLElement('<testsuite name="OWASP Advisor"/>');
        $counts = ['tests' => 0, 'failures' => 0, 'errors' => 0, 'skipped' => 0];
        foreach ($r['findings'] as $f) {
            $counts['tests']++;
            $case = $xml->addChild('testcase');
            $case->addAttribute('classname', $f['category']);
            $case->addAttribute('name', $f['id'].' '.$f['title'].' '.substr(hash('sha256', $f['fingerprint']), 0, 10));
            $type = $f['suppressed'] ? 'skipped' : match (Status::from($f['status'])) {
                Status::Fail,Status::Warning => 'failure',
                Status::Error => 'error',
                Status::Pass => null,
                default => 'skipped'
            };
            if ($type) {
                $counts[$type === 'skipped' ? $type : $type.'s']++;
                $case->addChild($type)->addAttribute('message', $f['message'].' '.$f['fix']);
            }
        }
        foreach ($counts as $key => $value) {
            $xml->addAttribute($key, (string) $value);
        }

        return $xml->asXML();
    }
}
