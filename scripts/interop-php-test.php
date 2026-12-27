<?php

declare(strict_types=1);

// Cross-language cryptographic verification between ePassh (Go) and
// laravel-hybrid-crypto / ePass-package (PHP) for both P-256 and ML-KEM-768.

$epassVendor = 'C:\laragon\www\ePass-package\vendor\autoload.php';
if (!is_file($epassVendor)) {
    fwrite(STDERR, "Missing ePass-package vendor autoload at {$epassVendor}\n");
    exit(1);
}

$testConfig = [
    'hybrid-crypto.anti_qcp' => false,
    'hybrid-crypto.kdf.hash' => 'sha256',
    'hybrid-crypto.kdf.info' => 'laravel-hybrid-crypto:v1',
];

function config(string|array|null $key = null, mixed $default = null): mixed
{
    global $testConfig;
    if (is_array($key)) {
        foreach ($key as $k => $v) {
            $testConfig[$k] = $v;
        }
        return true;
    }
    if ($key === null) {
        return $testConfig;
    }
    return $testConfig[$key] ?? $default;
}

require $epassVendor;

use Vendor\HybridCrypto\HybridCryptoManager;

$goHelper = __DIR__ . DIRECTORY_SEPARATOR . 'interop_helper.exe';
if (!is_file($goHelper)) {
    $envPrefix = 'set GOCACHE=D:\epassh\.gocache&& set GOMODCACHE=D:\epassh\.gomodcache&& set GOPATH=D:\epassh\.gopath&& set GOTOOLCHAIN=local&& ';
    $buildCmd = 'cd /d D:\epassh && ' . $envPrefix . 'go build -o "' . $goHelper . '" ./scripts/interop_helper';
    passthru($buildCmd, $buildCode);
    if ($buildCode !== 0) {
        exit($buildCode);
    }
}

function runGoHelper(string $goHelper, array $args, string $stdinData = ''): string
{
    $cmd = [$goHelper];
    foreach ($args as $k => $v) {
        $cmd[] = '-' . $k . '=' . $v;
    }
    $desc = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('Failed to launch Go helper');
    }
    fwrite($pipes[0], $stdinData);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    if ($rc !== 0) {
        throw new RuntimeException("Go helper exited {$rc}: {$err}");
    }
    return (string)$out;
}

function sortRecursive(mixed $v): mixed
{
    if (!is_array($v)) {
        return $v;
    }
    if (!array_is_list($v)) {
        ksort($v);
    }
    foreach ($v as $k => $item) {
        $v[$k] = sortRecursive($item);
    }
    return $v;
}

foreach ([false => 'p256', true => 'mlkem768'] as $antiQcp => $algo) {
    $testConfig['hybrid-crypto.anti_qcp'] = $antiQcp;
    $mgr = new HybridCryptoManager();
    $salt = 'sess-interop-' . $algo;
    $sample = [
        'session_id' => $salt,
        'mode' => 'login',
        'passport' => [
            'document_number' => 'P1234567',
            'surname' => 'GHAZALI',
            'given_names' => 'ALI',
        ],
    ];

    // Direction 1: Go generates keypair -> PHP encrypts -> Go decrypts
    $goKey = json_decode(runGoHelper($goHelper, ['op' => 'genkey', 'algo' => $algo]), true, 512, JSON_THROW_ON_ERROR);
    $phpEnc = $mgr->encryptData($sample, $salt, $goKey['public_key']);
    $goPlain = json_decode(runGoHelper($goHelper, [
        'op' => 'decrypt',
        'algo' => $algo,
        'seed' => $goKey['seed'],
        'salt' => $salt,
    ], json_encode($phpEnc, JSON_THROW_ON_ERROR)), true, 512, JSON_THROW_ON_ERROR);

    if (sortRecursive($goPlain) !== sortRecursive($sample)) {
        fwrite(STDERR, "FAIL [{$algo}] PHP -> Go mismatch: " . var_export($goPlain, true) . "\n");
        exit(1);
    }
    echo "[PASS] {$algo}: PHP HybridCryptoManager -> Go epassh\n";

    // Direction 2: PHP generates ephemeral keypair -> Go encrypts -> PHP decrypts
    $phpKey = $mgr->generateEphemeralKeyPair($algo);
    $goEnvJson = runGoHelper($goHelper, [
        'op' => 'encrypt',
        'pub' => $phpKey['public_key_b64'],
        'salt' => $salt,
    ], json_encode($sample, JSON_THROW_ON_ERROR));
    $goEnv = json_decode($goEnvJson, true, 512, JSON_THROW_ON_ERROR);
    $senderPub = $goEnv['ephemeral_public_key'] ?? $goEnv['public_key'] ?? '';
    $phpDecrypted = $mgr->decryptData($goEnv, $salt, $senderPub, false, $phpKey);

    if (sortRecursive($phpDecrypted) !== sortRecursive($sample)) {
        fwrite(STDERR, "FAIL [{$algo}] Go -> PHP mismatch: " . var_export($phpDecrypted, true) . "\n");
        exit(1);
    }
    echo "[PASS] {$algo}: Go epassh -> PHP HybridCryptoManager\n";
}

echo "All Go <-> PHP HybridCrypto interop tests passed!\n";
