<?php

// Run on a controlled signing host. The signing key never belongs in Laravel.
if ($argc !== 2 || ! is_file($argv[1])) {
    fwrite(STDERR, "Pass a guidance JSON file and supply a base64 Ed25519 secret on stdin.\n");
    exit(1);
}
$key = base64_decode(trim(stream_get_contents(STDIN)), true);
if (! $key || strlen($key) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
    fwrite(STDERR, "Invalid Ed25519 secret.\n");
    exit(1);
}
$bytes = file_get_contents($argv[1]);
json_decode($bytes, true, 20, JSON_THROW_ON_ERROR);
$signature = sodium_crypto_sign_detached($bytes, $key);
sodium_memzero($key);
echo json_encode(['payload' => base64_encode($bytes), 'signature' => base64_encode($signature)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES).PHP_EOL;
