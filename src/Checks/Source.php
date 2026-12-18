<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Support\Facades\File;
use PhpParser\Error;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;

final class Source implements SecurityCheckService
{
    private array $index = [];

    private bool $ready = false;

    private int $php = 0;

    private int $blade = 0;

    private array $errors = [];

    public function rules(): iterable
    {
        foreach ([
            'OA-0051' => [
                'A05',
                'Raw query review',
                'Unbound expressions require review.',
                'Use bindings for values and allowlist identifiers.',
                'queries',
            ],
            'OA-0052' => [
                'A05',
                'Unescaped Blade output',
                'Raw output bypasses normal escaping.',
                'Use escaped Blade expressions for plain text.',
                'blade',
            ],
            'OA-0014' => [
                'A01',
                'Outbound URL review',
                'Dynamic destinations require a trust policy.',
                'Review destination allowlists and redirect policy for HTTP calls.',
                'http-client',
            ],
            'OA-0093' => [
                'A09',
                'Sensitive log context',
                'Private fields may reach log storage.',
                'Redact sensitive context before logging.',
                'logging',
            ],
            'OA-0100' => [
                'A10',
                'Empty catch blocks',
                'Ignored exceptions can obscure failures.',
                'Report exceptions or document deliberate recovery.',
                'errors',
            ],
            'OA-0120' => [
                'A10',
                'Successful exception fallback',
                'Returning true on an exception may bypass a business rule.',
                'Review the fallback and make the intended behaviour explicit.',
                'errors',
            ],
            'OA-0121' => [
                'A10',
                'Explicit HTTP timeouts',
                'Long waits can block workers.',
                'Verify a timeout on the client or its shared configuration.',
                'http-client',
            ],
            'OA-0122' => [
                'A10',
                'Stream cleanup',
                'Unreleased streams can exhaust resources.',
                'Review ownership and close streams in a finally block.',
                'filesystem',
            ],
            'OA-0053' => [
                'A05',
                'Blade POST form review',
                'State-changing requests require CSRF protection.',
                'Check for a shared token component or use @csrf.',
                'csrf',
            ],
            'OA-0044' => [
                'A04',
                'Password assignment review',
                'Credential storage requires hashing.',
                'Verify a hashed model cast or a hashing service before persistence.',
                'hashing',
            ],
        ] as $id => [$cat,$name,$risk,$fix,$doc]) {
            yield new Rule(
                $id,
                $cat,
                S::Medium,
                $name,
                $risk,
                $fix,
                function () use ($id) {
                    $this->build();
                    $blade = in_array($id, ['OA-0052', 'OA-0053']);
                    if (! ($blade ? $this->blade : $this->php) && ($blade || ! $this->errors)) {
                        return null;
                    }

                    return array_merge($this->index[$id] ?? [], $blade ? [] : $this->errors);
                },
                null,
                $doc,
                match ($id) {
                    'OA-0100' => 'check_empty_catch_blocks',
                    'OA-0120' => 'check_fail_open',
                    'OA-0121' => 'check_timeout_handling',
                    'OA-0122' => 'check_resource_cleanup',
                    default => null
                }
            );
        }
    }

    private function build(): void
    {
        if ($this->ready) {
            return;
        }
        $parser = (new ParserFactory)->createForNewestSupportedVersion();
        $finder = new NodeFinder;
        $seen = [];
        foreach (config('owaspadvisor.checks.injection.scan_directories') as $dir) {
            $root = realpath(base_path($dir));
            if (! $root) {
                continue;
            }
            if (! str_starts_with($root, realpath(base_path()).DIRECTORY_SEPARATOR)) {
                throw new \InvalidArgumentException;
            }
            foreach (File::allFiles($root) as $file) {
                if ($file->getExtension() !== 'php' || $file->isLink() || isset($seen[$file->getPathname()])) {
                    continue;
                }
                $seen[$file->getPathname()] = true;
                $path = str_replace('\\', '/', substr($file->getPathname(), strlen(realpath(base_path())) + 1));
                $code = File::get($file->getPathname());
                $lines = explode("\n", $code);
                $add = function ($id, $line, $message) use ($path, $lines) {
                    $this->index[$id][] = Finding::review($message, $path, $line, hash('sha256', trim($lines[$line - 1] ?? '')));
                };
                if (str_ends_with($path, '.blade.php')) {
                    $this->blade++;
                    foreach ([
                        'OA-0052' => '/\{!!/',
                        'OA-0053' => '~<form\b[^>]*method\s*=\s*["\x27]?post\b[^>]*>(?:(?!</form>|@csrf|csrf_field).)*</form>~is',
                    ] as $id => $regex) {
                        preg_match_all($regex, $code, $matches, PREG_OFFSET_CAPTURE);
                        foreach ($matches[0] as [,$offset]) {
                            $add($id, 1 + substr_count(substr($code, 0, $offset), "\n"), 'Review Blade markup.');
                        }
                    }

                    continue;
                }
                $this->php++;
                try {
                    $nodes = $parser->parse($code) ?? [];
                } catch (Error $error) {
                    $this->errors[] = new Finding(Status::Error, 'PHP parse failed.', $path, $error->getStartLine());

                    continue;
                }
                foreach ($finder->findInstanceOf($nodes, Stmt\Catch_::class) as $catch) {
                    if (! $catch->stmts) {
                        $add('OA-0100', $catch->getStartLine(), 'Empty catch.');
                    }
                    foreach ($catch->stmts as $stmt) {
                        if ($stmt instanceof Stmt\Return_ && $stmt->expr instanceof Expr\ConstFetch && strtolower($stmt->expr->name->toString()) === 'true') {
                            $add('OA-0120', $stmt->getStartLine(), 'Returns true in catch.');
                        }
                    }
                }
                foreach ($finder->findInstanceOf($nodes, Expr\Assign::class) as $assign) {
                    if ($assign->var instanceof Expr\PropertyFetch && $assign->var->name instanceof Node\Identifier && $assign->var->name->name === 'password' && $assign->expr instanceof Expr\Variable) {
                        $add('OA-0044', $assign->getStartLine(), 'Direct password assignment.');
                    }
                }
                foreach ($finder->findInstanceOf($nodes, Expr\CallLike::class) as $call) {
                    if ($call->isFirstClassCallable()) {
                        continue;
                    }
                    $line = $call->getStartLine();
                    if ($call instanceof Expr\FuncCall && $call->name instanceof Node\Name && $call->name->toString() === 'fopen' && ! str_contains($code, 'fclose(')) {
                        $add('OA-0122', $line, 'Stream opened without a local close marker.');
                    }
                    if (! ($call instanceof Expr\MethodCall || $call instanceof Expr\StaticCall) || ! $call->name instanceof Node\Identifier) {
                        continue;
                    }
                    $method = $call->name->name;
                    $args = $call->getArgs();
                    $first = $args[0]->value ?? null;
                    $class = $call instanceof Expr\StaticCall && $call->class instanceof Node\Name ? $call->class->getLast() : null;
                    if ((in_array($method, ['whereRaw', 'havingRaw', 'selectRaw', 'orderByRaw']) || ($class === 'DB' && in_array($method, ['raw', 'unprepared']))) && ! $first instanceof Scalar\String_) {
                        $add('OA-0051', $line, 'Dynamic raw expression.');
                    }
                    if ($class === 'Http' && in_array($method, ['get', 'post', 'put', 'delete', 'patch'])) {
                        if (! $first instanceof Scalar\String_) {
                            $add('OA-0014', $line, 'Dynamic HTTP destination.');
                        }
                        $add('OA-0121', $line, 'Direct HTTP call. Check shared timeout settings.');
                    }
                    if ($class === 'Log' && isset($args[1]) && $args[1]->value instanceof Expr\Array_) {
                        foreach ($args[1]->value->items as $item) {
                            if ($item->key instanceof Scalar\String_ && in_array(strtolower($item->key->value), ['password', 'token', 'secret', 'authorization'])) {
                                $add('OA-0093', $line, 'Sensitive context key.');
                            }
                        }
                    }
                }
            }
        }
        $this->ready = true;
    }
}
