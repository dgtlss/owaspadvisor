<?php

namespace Dgtlss\OWASPAdvisor\Tests\Unit;

use Dgtlss\OWASPAdvisor\Tests\TestCase;
use Illuminate\Support\Facades\Route;

final class AccessControlTest extends TestCase
{
    public function test_only_protected_routes_are_reviewed(): void
    {
        Route::get('/public', fn () => 1);
        Route::get('/admin/login', fn () => 1);
        $this->check('OA-0011', 'skipped');
        Route::middleware(['auth:web', 'verified', 'can:view'])->group(fn () => Route::get('/admin/users', fn () => 1));
        foreach (['OA-0011', 'OA-0012', 'OA-0075'] as $id) {
            $this->check($id, 'pass');
        }
        Route::get('/admin/other', fn () => 1)->middleware('unrelated-auth');
        $this->check('OA-0011', 'warning');
        $this->assertStringContainsString('admin/other', $this->findingFor('OA-0011')['message']);
    }

    public function test_profiles_and_throttling(): void
    {
        config(['owaspadvisor.profile' => 'api']);
        Route::get('/api/private/doc', fn () => 1);
        Route::post('/login', fn () => 1)->middleware('throttle:6,1');
        $this->check('OA-0011', 'warning');
        $this->check('OA-0074', 'pass');
        config(['owaspadvisor.checks.access_control.enabled' => false]);
        $this->check('OA-0011', 'skipped');
    }

    public function test_cors_policy(): void
    {
        foreach ([[null, 'unknown'], [['*'], 'warning'], [['https://example.org'], 'pass']] as [$origins,$expected]) {
            config(['cors.allowed_origins' => $origins]);
            $this->check('OA-0013', $expected);
        }
    }
}
