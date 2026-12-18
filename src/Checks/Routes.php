<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Auth\Middleware\Authorize;
use Illuminate\Auth\Middleware\EnsureEmailIsVerified;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Support\Str;

final class Routes implements SecurityCheckService
{
    private function inspect(string $kind): array|Finding
    {
        $profile = config('owaspadvisor.profile');
        $patterns = config("owaspadvisor.profiles.$profile");
        if (! is_array($patterns)) {
            throw new \InvalidArgumentException;
        }
        $protected = array_merge($patterns, config('owaspadvisor.protected_routes'));
        $issues = [];
        $count = 0;
        foreach (app('router')->getRoutes()->getRoutes() as $route) {
            $uri = $route->uri();
            if ($kind === 'auth') {
                if (Str::is(config('owaspadvisor.public_routes'), $uri) || (! config('owaspadvisor.checks.access_control.strict_mode') && ! Str::is($protected, $uri))) {
                    continue;
                }
            } elseif ($kind === 'throttle') {
                if (! in_array('POST', $route->methods()) || ! Str::is(['login', '*/login', 'forgot-password', '*/forgot-password'], $uri)) {
                    continue;
                }
            } elseif (Str::is(config('owaspadvisor.public_routes'), $uri) || ! Str::is($protected, $uri)) {
                continue;
            }
            $count++;
            $middleware = app('router')->gatherRouteMiddleware($route);
            $matches = false;
            foreach ($middleware as $m) {
                if (! is_string($m)) {
                    continue;
                }
                $class = explode(':', $m)[0];
                $matches = match ($kind) {
                    'auth' => is_a($class, Authenticate::class, true) || in_array($class, config('owaspadvisor.auth_middleware'), true) || in_array($class, ['auth', 'auth.basic', 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth'], true),
                    'throttle' => is_a($class, ThrottleRequests::class, true) || $class === 'throttle',
                    'verified' => is_a($class, EnsureEmailIsVerified::class, true) || $class === 'verified',
                    default => $class === 'can' || is_a($class, Authorize::class, true) || Str::startsWith($class, ['Spatie\\Permission\\Middleware\\', 'Spatie\\Permission\\Middlewares\\'])
                };
                if ($matches) {
                    break;
                }
            }
            $subject = implode('|', $route->methods()).' '.$route->getDomain().'/'.$uri;
            if (! $matches) {
                $issues[] = Finding::review("No recognised $kind middleware on $subject. Verify other controls.", subject: $subject);
            }
        }

        return $count ? $issues : new Finding(Status::Skipped, 'No matching routes.');
    }

    public function rules(): iterable
    {
        foreach ([
            'auth' => ['OA-0011', S::High, 'Authentication', 'Apply auth with the appropriate guard.'],
            'authorize' => ['OA-0012', S::Medium, 'Authorisation', 'Confirm policies, gates or role middleware enforce access.'],
            'throttle' => [
                'OA-0074',
                S::Medium,
                'Login throttling',
                'Verify rate limits in middleware or the authentication pipeline.',
            ],
            'verified' => ['OA-0075', S::Low, 'Email verification', 'Confirm whether verified email is required for these routes.'],
        ] as $kind => [$id,$level,$name,$fix]) {
            yield new Rule(
                $id,
                in_array($kind, ['auth', 'authorize'], true) ? 'A01' : 'A07',
                $level,
                "$name middleware",
                "$name may be absent on selected routes.",
                $fix,
                fn () => $this->inspect($kind),
                null,
                'middleware'
            );
        }
        yield new Rule(
            'OA-0013',
            'A01',
            S::Medium,
            'CORS origins',
            'Broad browser access may conflict with the intended origin policy.',
            'List trusted origins for private endpoints or document intentional public access.',
            function () {
                $origins = config('cors.allowed_origins');
                if ($origins === null) {
                    return null;
                }

                return in_array('*', $origins, true) || array_intersect(['.*', '/^.*$/'], config('cors.allowed_origins_patterns', [])) ? Finding::review('Wildcard origin policy.') : true;
            },
            'config/cors.php',
            'routing'
        );
    }
}
