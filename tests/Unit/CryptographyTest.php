<?php

namespace Dgtlss\OWASPAdvisor\Tests\Unit;

use Dgtlss\OWASPAdvisor\Tests\TestCase;

final class CryptographyTest extends TestCase
{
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
}
