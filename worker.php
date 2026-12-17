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

$failed = false;
$totalStart = microtime(true);
$totalBudget = 600; // keep below systemd TimeoutStartSec=900
foreach ($users as $user) {
    if (microtime(true) - $totalStart >= $totalBudget) {
        fwrite(STDERR, "Schuldock-Weiterleitung: Gesamtzeitlimit erreicht, Rest beim nächsten Lauf.\n");
        break;
    }
    try {
        if (!userAllowed($cfg, $user) || !userIsActive($user)) {
            continue;
        }
    } catch (Throwable $e) {
        fwrite(STDERR, "$user: Rechteprüfung fehlgeschlagen: " . $e->getMessage() . "\n");
        $failed = true;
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
        $res = syncUser($dataDir, $user, $cfg, $data, $cyrusPw, 60, static function (string $line): void {
            echo $line, "\n";
        });
        echo $user, ': ', $res['delivered'], ' Nachricht(en)',
            !empty($res['partial']) ? ' (Teilabgleich, Rest beim nächsten Lauf)' : '',
            $res['error'] !== null ? ' – Fehler: ' . $res['error'] : '', "\n";
        if ($res['error'] !== null) {
            $failed = true;
        }
    } catch (Throwable $e) {
        fwrite(STDERR, "$user: Fehler: " . $e->getMessage() . "\n");
        $failed = true;
    } finally {
        unlockUser($lock);
    }
}
exit($failed ? 1 : 0);
