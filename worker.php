<?php
declare(strict_types=1);

// CLI worker run by iserv-schuldock-weiterleitung-sync.service (systemd timer).
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}

require __DIR__ . '/lib.php';
require __DIR__ . '/imap.php';

try {
    $cfg = loadConfigFile();
    $cyrusPw = cyrusPassword();
    $dataDir = stateDir($cfg);
    $users = listUserFiles($dataDir);
} catch (Throwable $e) {
    fwrite(STDERR, 'Schuldock-Weiterleitung: ' . $e->getMessage() . "\n");
    exit(1);
}

foreach ($users as $user) {
    if (!userAllowed($cfg, $user)) {
        continue;
    }
    $lock = lockUser($dataDir, $user, false);
    if ($lock === false) {
        fwrite(STDERR, "$user: übersprungen (läuft bereits)\n");
        continue;
    }
    try {
        $data = loadUser($dataDir, $user);
        if (!$data || empty($data['enabled']) || empty($data['password_enc']) || empty($data['schuldock_user']) || empty($data['folders'])) {
            continue;
        }
        $res = syncUser($dataDir, $user, $cfg, $data, $cyrusPw, 90, static function (string $line): void {
            echo $line, "\n";
        });
        echo $user, ': ', $res['delivered'], ' Nachricht(en)',
            $res['error'] !== null ? ' – Fehler: ' . $res['error'] : '', "\n";
    } catch (Throwable $e) {
        fwrite(STDERR, "$user: Fehler: " . $e->getMessage() . "\n");
    } finally {
        unlockUser($lock);
    }
}
