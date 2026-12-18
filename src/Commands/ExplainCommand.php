<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\OWASPAdvisor;
use Illuminate\Console\Command;

final class ExplainCommand extends Command
{
    protected $signature = 'owasp:explain {rule?}';

    protected $description = 'List rules or explain one policy';

    public function handle(OWASPAdvisor $advisor): int
    {
        $id = $this->argument('rule');
        foreach ($advisor->rules() as $rule) {
            if ($id && $id !== $rule->id) {
                continue;
            }
            $this->line("$rule->id   $rule->category   $rule->title");
            if ($id) {
                $this->line(implode("\n", [$rule->severity->value, $rule->risk, $rule->fix, ...$rule->metadata()['references']]));

                return 0;
            }
        }

        return $id ? 1 : 0;
    }
}
