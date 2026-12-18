<?php

namespace Dgtlss\OWASPAdvisor\Tests\Unit;

use Dgtlss\OWASPAdvisor\Tests\TestCase;

final class CryptographyTest extends TestCase
{
    public function test_key_length_encoding_and_cipher(): void
    {
        foreach (['', 'base64:bad', 'short', str_repeat('a', 33)] as $bad) {
            config(['app.key' => $bad]);
            $this->check('OA-0041', 'fail');
        }
        config(['app.key' => 'base64:'.base64_encode(random_bytes(32)), 'app.cipher' => 'AES-256-CBC']);
        $this->check('OA-0041', 'pass');
        config(['app.cipher' => 'AES-128-CBC']);
        $this->check('OA-0041', 'fail');
    }

    public function test_password_hash_settings(): void
    {
        foreach ([
            ['custom', 12, 'unknown'],
            ['bcrypt', 4, 'fail'],
            ['bcrypt', 12, 'pass'],
            ['argon2id', 8, 'fail'],
            ['argon', 65536, 'pass'],
        ] as [$driver,$cost,$expected]) {
            config([
                'hashing.driver' => $driver,
                'hashing.bcrypt.rounds' => $cost,
                'hashing.argon.memory' => $cost,
                'hashing.argon.time' => 2,
            ]);
            $this->check('OA-0043', $expected);
        }
    }

    public function test_https_and_cookies(): void
    {
        config(['app.url' => 'http://example.org', 'session.secure' => false]);
        $this->check('OA-0042', 'fail');
        $this->check('OA-0071', 'fail');
        config([
            'app.url' => 'https://example.org',
            'session.secure' => true,
            'session.http_only' => true,
            'session.same_site' => 'lax',
        ]);
        $this->check('OA-0042', 'pass');
        $this->check('OA-0071', 'pass');
    }
}
