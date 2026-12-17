<?php
declare(strict_types=1);
// Router for `php -S` (see units/iserv-schuldock-weiterleitung.service).
// Per-user settings: fetch mail from Schuldock via IMAP and append it into chosen local Cyrus folders.
if (str_starts_with((string)parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/fonts/')) {
    return false; // php -S serves the file
}
require __DIR__ . '/lib.php';
require __DIR__ . '/imap.php';

$cfg = loadConfigFile();
// Debian package: chkoauthclients writes the client credentials, systemd passes them in as "oauth".
$credDir = getenv('CREDENTIALS_DIRECTORY');
if ($credDir && is_file($credDir . '/oauth')) {
    $oauth = require $credDir . '/oauth';
    $cfg['client_id'] = (string)($oauth['clientId'] ?? ($cfg['client_id'] ?? ''));
    $cfg['client_secret'] = (string)($oauth['clientSecret'] ?? ($cfg['client_secret'] ?? ''));
}
// Manual installations may put OAuth credentials into config.php.
define('ISERV', rtrim((string)$cfg['iserv_url'], '/'));
define('BASE', rtrim((string)parse_url((string)$cfg['base_url'], PHP_URL_PATH), '/'));

header("Content-Security-Policy: frame-ancestors " . ISERV . "; default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; script-src 'unsafe-inline'; form-action 'self'");
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$dataDir = stateDir($cfg);
ensureDir($dataDir);
$sessionDir = $dataDir . '/sessions';
ensureDir($sessionDir);
@chmod($sessionDir, 0700);
ini_set('session.use_strict_mode', '1');
session_save_path($sessionDir);

session_name('SCHULDOCKSESS');
session_set_cookie_params(['lifetime' => 0, 'path' => BASE . '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();

$path = (string)parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (BASE !== '' && str_starts_with($path, BASE)) {
    $path = substr($path, strlen(BASE)) ?: '/';
}
$redirectUri = rtrim((string)$cfg['base_url'], '/') . '/callback';

function http(string $url, array $opts): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, $opts + [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($body === false || $code !== 200) {
        fail(502, 'IServ-Anmeldung fehlgeschlagen.');
    }
    return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
}

function fail(int $code, string $msg): never
{
    http_response_code($code);
    echo '<!doctype html><meta charset="utf-8"><p>' . htmlspecialchars($msg) . '</p>';
    exit;
}

function b64url(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

// --- OAuth callback --------------------------------------------------------
if ($path === '/callback') {
    $state = $_SESSION['oauth_state'] ?? null;
    unset($_SESSION['oauth_state']);
    if (!$state || !hash_equals($state, (string)($_GET['state'] ?? '')) || empty($_GET['code'])) {
        fail(400, 'Ungültige Anmeldung. Bitte Seite neu laden.');
    }
    $token = http(ISERV . '/iserv/auth/public/token', [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query([ // IServ only supports client_secret_post
            'client_id' => (string)($cfg['client_id'] ?? ''),
            'client_secret' => (string)($cfg['client_secret'] ?? ''),
            'grant_type' => 'authorization_code',
            'code' => (string)$_GET['code'],
            'redirect_uri' => $redirectUri,
            'code_verifier' => (string)($_SESSION['pkce'] ?? ''),
        ]),
    ]);
    unset($_SESSION['pkce']);
    $info = http(ISERV . '/iserv/auth/userinfo', [CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . (string)$token['access_token']]]);
    $localUser = (string)($info['preferred_username'] ?? '');
    if (!validLocalUser($localUser)) {
        fail(403, 'Benutzerkonto konnte nicht ermittelt werden.');
    }
    if (!userAllowed($cfg, $localUser) || !userIsActive($localUser)) {
        fail(403, 'Diese Seite ist nur für ausgewählte Benutzerkonten freigeschaltet.');
    }
    session_regenerate_id(true);
    $_SESSION['uid'] = $localUser;
    header('Location: ' . BASE . '/');
    exit;
}

// --- Not logged in: start OAuth (silent if the IServ session exists) -------
if (empty($_SESSION['uid']) || !is_string($_SESSION['uid']) || !validLocalUser($_SESSION['uid'])) {
    $_SESSION['oauth_state'] = b64url(random_bytes(24));
    $_SESSION['pkce'] = b64url(random_bytes(48));
    header('Location: ' . ISERV . '/iserv/auth/auth?' . http_build_query([
        'response_type' => 'code',
        'client_id' => (string)($cfg['client_id'] ?? ''),
        'redirect_uri' => $redirectUri,
        'scope' => 'openid profile',
        'state' => $_SESSION['oauth_state'],
        'code_challenge' => b64url(hash('sha256', $_SESSION['pkce'], true)),
        'code_challenge_method' => 'S256',
    ]));
    exit;
}

// --- Logged in --------------------------------------------------------------
$localUser = (string)$_SESSION['uid'];
if (!userAllowed($cfg, $localUser) || !userIsActive($localUser)) {
    session_destroy();
    fail(403, 'Diese Seite ist nur für ausgewählte Benutzerkonten freigeschaltet.');
}
$csrf = $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
$flash = $_SESSION['flash'] ?? null;
$flashArea = (string)($_SESSION['flash_area'] ?? '');
$flashType = (string)($_SESSION['flash_type'] ?? 'ok');
unset($_SESSION['flash'], $_SESSION['flash_area'], $_SESSION['flash_type']);
if (!in_array($flashType, ['ok', 'warn', 'error'], true)) {
    $flashType = 'ok';
}
$error = null;
$errorArea = '';
$postUser = null;
$postEnabled = null;

$cyrusPw = null;
$cyrusError = null;
try {
    $cyrusPw = cyrusPassword();
} catch (Throwable $e) {
    $cyrusError = $e->getMessage();
}

$flashRedirect = static function (string $msg, string $area = '', string $type = 'ok'): never {
    $_SESSION['flash'] = $msg;
    $_SESSION['flash_area'] = $area;
    $_SESSION['flash_type'] = $type;
    header('Location: ' . BASE . '/');
    exit;
};

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $token = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $token)) {
        fail(400, 'Ungültige Anfrage. Bitte Seite neu laden.');
    }
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'save') {
        $errorArea = 'access';
        $username = trim((string)($_POST['schuldock_user'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $enabled = isset($_POST['enabled']);
        $postUser = $username;
        $postEnabled = $enabled;
        if ($username === '') {
            $error = 'Bitte Schuldock-Benutzerkonto angeben.';
        } elseif (preg_match('/[\r\n\0]/', $username) || strlen($username) > 200) {
            $error = 'Ungültiges Schuldock-Benutzerkonto.';
        } else {
            $lock = lockUser($dataDir, $localUser, false);
            if ($lock === false) {
                $flashRedirect('Gerade läuft ein Abgleich oder eine andere Änderung – bitte kurz warten.', 'access', 'warn');
            } else {
                try {
                    $data = loadUser($dataDir, $localUser) ?? userDefaults();
                    $oldUser = (string)$data['schuldock_user'];
                    $plain = $password;
                    if ($plain === '' && !empty($data['password_enc'])) {
                        try {
                            $plain = (string)decryptSecret(encryptionKey($dataDir), (string)$data['password_enc']);
                        } catch (Throwable $e) {
                            $plain = '';
                        }
                    }
                    if ($plain === '') {
                        $error = 'Bitte Schuldock-Passwort angeben.';
                    } elseif (preg_match('/[\r\n\0]/', $plain)) {
                        $error = 'Ungültiges Passwort.';
                    } else {
                        $foldersCache = null;
                        if ($enabled) {
                            try {
                                $remote = connectSchuldockImap($cfg, $username, $plain, 10.0);
                                try {
                                    $foldersCache = schuldockFolderNames($remote);
                                } finally {
                                    $remote->close();
                                }
                            } catch (Throwable $e) {
                                $error = 'Anmeldung bei Schuldock fehlgeschlagen: ' . $e->getMessage();
                            }
                        }
                        if ($error === null) {
                            $key = encryptionKey($dataDir);
                            $accountChanged = $oldUser !== '' && strcasecmp($oldUser, $username) !== 0;
                            $data['schuldock_user'] = $username;
                            if ($password !== '') {
                                $data['password_enc'] = encryptSecret($key, $password);
                            }
                            $data['enabled'] = $enabled;
                            if ($accountChanged) {
                                $data['folders'] = [];
                                clearDelivered($dataDir, $localUser);
                                $data['schuldock_folders'] = $foldersCache ?? [];
                            } elseif ($foldersCache !== null) {
                                $data['schuldock_folders'] = $foldersCache;
                            }
                            saveUser($dataDir, $localUser, $data);
                            $flashRedirect($enabled ? 'Zugangsdaten gespeichert.' : 'Einstellungen gespeichert.', 'access');
                        }
                    }
                } catch (Throwable $e) {
                    $error = $e->getMessage();
                } finally {
                    unlockUser($lock);
                }
            }
        }
    } elseif ($action === 'folder_add') {
        $errorArea = 'folders';
        $lock = lockUser($dataDir, $localUser, false);
        if ($lock === false) {
            $flashRedirect('Gerade läuft ein Abgleich oder eine andere Änderung – bitte kurz warten.', 'folders', 'warn');
        } else {
            try {
                $data = loadUser($dataDir, $localUser);
                if (!$data || empty($data['schuldock_user']) || empty($data['password_enc'])) {
                    $error = 'Bitte zuerst Zugangsdaten speichern.';
                } elseif ($cyrusPw === null) {
                    $error = 'Lokale Ordner nicht verfügbar: ' . ($cyrusError ?? 'Cyrus-Zugangsdaten fehlen.');
                } else {
                    $password = decryptSecret(encryptionKey($dataDir), (string)$data['password_enc']);
                    if ($password === null) {
                        $error = 'Gespeichertes Passwort konnte nicht entschlüsselt werden. Bitte erneut eingeben.';
                    } else {
                        $remote = null;
                        $local = null;
                        try {
                            $remote = connectSchuldockImap($cfg, (string)$data['schuldock_user'], $password, 10.0);
                            $remoteFolders = schuldockFolderNames($remote);
                            $local = connectLocalImap($cfg, $localUser, $cyrusPw, 10.0);
                            $localFolders = localFolderNames($local);
                            $existing = folderSet($localFolders);
                            $source = (string)($_POST['source'] ?? '');
                            $destNew = trim((string)($_POST['dest_new'] ?? ''));
                            $destExisting = (string)($_POST['dest_existing'] ?? '');
                            $backfill = isset($_POST['backfill']);
                            $mapped = array_map(static fn(array $m): string => (string)($m['source'] ?? ''), $data['folders']);
                            if ($source === '' || !in_array($source, $remoteFolders, true)) {
                                $error = 'Bitte einen Schuldock-Ordner auswählen.';
                            } elseif (in_array($source, $mapped, true)) {
                                $error = 'Dieser Schuldock-Ordner ist bereits zugeordnet.';
                            } elseif ($destNew !== '') {
                                $err = validateNewFolderName($destNew);
                                if ($err !== null) {
                                    $error = $err;
                                } else {
                                    $dest = localMailboxForNewFolder($destNew);
                                    ensureLocalFolder($local, $dest, $existing);
                                    $state = initialFolderState($remote, $source, $backfill);
                                    $data['folders'][] = ['source' => $source, 'dest' => $dest, 'backfill' => $backfill, 'state' => $state];
                                    $data['schuldock_folders'] = $remoteFolders;
                                    saveUser($dataDir, $localUser, $data);
                                    $flashRedirect('Ordner hinzugefügt.', 'folders');
                                }
                            } elseif ($destExisting !== '' && in_array($destExisting, $localFolders, true)) {
                                $state = initialFolderState($remote, $source, $backfill);
                                $data['folders'][] = ['source' => $source, 'dest' => $destExisting, 'backfill' => $backfill, 'state' => $state];
                                $data['schuldock_folders'] = $remoteFolders;
                                saveUser($dataDir, $localUser, $data);
                                $flashRedirect('Ordner hinzugefügt.', 'folders');
                            } else {
                                $error = 'Bitte einen Zielordner auswählen oder einen neuen Namen angeben.';
                            }
                        } catch (Throwable $e) {
                            $error = 'Ordner konnte nicht hinzugefügt werden: ' . $e->getMessage();
                        } finally {
                            if ($remote) {
                                $remote->close();
                            }
                            if ($local) {
                                $local->close();
                            }
                        }
                    }
                }
            } catch (Throwable $e) {
                $error = $e->getMessage();
            } finally {
                unlockUser($lock);
            }
        }
    } elseif ($action === 'folder_remove') {
        $errorArea = 'folders';
        $lock = lockUser($dataDir, $localUser, false);
        if ($lock === false) {
            $flashRedirect('Gerade läuft ein Abgleich oder eine andere Änderung – bitte kurz warten.', 'folders', 'warn');
        } else {
            try {
                $data = loadUser($dataDir, $localUser);
                $idx = (int)($_POST['idx'] ?? -1);
                if (!$data || !isset($data['folders'][$idx])) {
                    $error = 'Ordnerzuordnung nicht gefunden.';
                } else {
                    array_splice($data['folders'], $idx, 1);
                    saveUser($dataDir, $localUser, $data);
                    $flashRedirect('Ordner entfernt.', 'folders');
                }
            } catch (Throwable $e) {
                $error = $e->getMessage();
            } finally {
                unlockUser($lock);
            }
        }
    } elseif ($action === 'sync') {
        $errorArea = 'sync';
        if ($cyrusPw === null) {
            $error = 'Cyrus-Zugangsdaten fehlen: ' . ($cyrusError ?? '');
        } else {
            $lock = lockUser($dataDir, $localUser, false);
            if ($lock === false) {
                $flashRedirect('Gerade läuft ein Abgleich oder eine andere Änderung – bitte kurz warten.', 'sync', 'warn');
            }
            try {
                $data = loadUser($dataDir, $localUser);
                if (!$data || empty($data['enabled']) || empty($data['password_enc']) || empty($data['folders'])) {
                    $error = 'Der E-Mail-Abgleich ist nicht vollständig eingerichtet.';
                } else {
                    $res = syncUser($dataDir, $localUser, $cfg, $data, $cyrusPw, 20);
                    if ($res['error'] !== null) {
                        $msg = 'Fehler beim Abgleich: ' . $res['error'];
                        if ($res['delivered'] > 0) {
                            $msg = $res['delivered'] . ' Nachricht(en) übernommen; ' . $msg;
                        }
                        $flashRedirect($msg, 'sync', 'error');
                    }
                    if (!empty($res['partial'])) {
                        $msg = 'Abgleich teilweise abgeschlossen: ' . ($res['delivered'] > 0 ? $res['delivered'] . ' Nachricht(en) übernommen' : 'noch keine neuen Nachrichten')
                            . ' (Zeitlimit erreicht – Rest folgt beim nächsten Lauf).';
                        $flashRedirect($msg, 'sync', 'warn');
                    }
                    $flashRedirect(
                        $res['delivered'] === 0
                            ? 'Abgleich abgeschlossen: keine neuen Nachrichten.'
                            : 'Abgleich abgeschlossen: ' . $res['delivered'] . ' Nachricht(en) übernommen.',
                        'sync'
                    );
                }
            } catch (Throwable $e) {
                $error = $e->getMessage();
            } finally {
                unlockUser($lock);
            }
        }
    } elseif ($action === 'delete') {
        $errorArea = 'access';
        $lock = lockUser($dataDir, $localUser, false);
        if ($lock === false) {
            $flashRedirect('Gerade läuft ein Abgleich oder eine andere Änderung – bitte kurz warten.', 'access', 'warn');
        } else {
            try {
                deleteUserData($dataDir, $localUser);
                $flashRedirect('Zugangsdaten und Einstellungen gelöscht.', 'access');
            } catch (Throwable $e) {
                $error = $e->getMessage();
            } finally {
                unlockUser($lock);
            }
        }
    } else {
        fail(400, 'Unbekannte Aktion.');
    }
}

// --- Load data for rendering ------------------------------------------------
$data = loadUser($dataDir, $localUser) ?? userDefaults();
$hasCreds = !empty($data['schuldock_user']) && !empty($data['password_enc']);

$remoteFolders = [];
$remoteError = null;
if ($hasCreds) {
    $pw = decryptSecret(encryptionKey($dataDir), (string)$data['password_enc']);
    if ($pw === null) {
        $remoteError = 'Gespeichertes Passwort konnte nicht entschlüsselt werden.';
    } else {
        try {
            $r = connectSchuldockImap($cfg, (string)$data['schuldock_user'], $pw, 10.0);
            try {
                $remoteFolders = schuldockFolderNames($r);
            } finally {
                $r->close();
            }
        } catch (Throwable $e) {
            $remoteError = 'Schuldock-Ordner konnten nicht geladen werden: ' . $e->getMessage();
            $remoteFolders = is_array($data['schuldock_folders'] ?? null) ? $data['schuldock_folders'] : [];
        }
    }
}

$localFolders = [];
$localError = null;
if ($hasCreds) {
    if ($cyrusPw === null) {
        $localError = $cyrusError ?? 'Cyrus-Zugangsdaten fehlen.';
    } else {
        try {
            $l = connectLocalImap($cfg, $localUser, $cyrusPw, 10.0);
            try {
                $localFolders = localFolderNames($l);
            } finally {
                $l->close();
            }
        } catch (Throwable $e) {
            $localError = 'Lokale Ordner konnten nicht geladen werden: ' . $e->getMessage();
        }
    }
}

$mappedSources = [];
foreach ($data['folders'] as $m) {
    if (isset($m['source'])) {
        $mappedSources[(string)$m['source']] = true;
    }
}
$availableSources = array_values(array_filter($remoteFolders, static fn(string $n): bool => !isset($mappedSources[$n])));
$formUser = $postUser ?? (string)$data['schuldock_user'];
$formEnabled = $postEnabled ?? !empty($data['enabled']);
$h = static fn($v): string => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$lastRun = !empty($data['last_run']) ? date('d.m.Y H:i', strtotime((string)$data['last_run'])) : null;
$renderAlert = static function (string $area) use ($flash, $flashArea, $flashType, $error, $errorArea, $h): void {
    if ($error !== null && $errorArea === $area) {
        echo '<div class="alert error" role="alert">' . $h($error) . '</div>';
        return;
    }
    if ($flash !== null && $flashArea === $area) {
        echo '<div class="alert ' . $h($flashType) . '" role="' . ($flashType === 'error' ? 'alert' : 'status') . '">' . $h($flash) . '</div>';
    }
};
?>
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Schuldock-Weiterleitung</title>
<style>
  @font-face { font-family: "Source Sans Pro"; font-weight: 400; src: url(<?= BASE ?>/fonts/SourceSansPro-Regular.woff2) format("woff2"); }
  @font-face { font-family: "Source Sans Pro"; font-weight: 600 700; src: url(<?= BASE ?>/fonts/SourceSansPro-Semibold.woff2) format("woff2"); }
  :root {
    --bg: #f2f2f2; --content: #fff; --text: #1a1a1a; --muted: #666; --border: #e6e6e6;
    --brand: #0062b3; --success: #4abf40; --warning: #ffc219; --danger: #d92638;
  }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #0d0d0d; --content: #1a1a1a; --text: #fff; --muted: #999; --border: #404040;
      --brand: #66baff; --success: #2d7326; --warning: #fab700; --danger: #c32232; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 16px; background: var(--bg); color: var(--text);
    font: 16px/1.35 "Source Sans Pro", "Open Sans", Arial, sans-serif; }
  .panel { background: var(--content); box-shadow: 0 1px 1px rgba(0,0,0,.05); margin-bottom: 20px; max-width: 760px; }
  .panel-heading { padding: 16px 16px 0; }
  .panel-title { font-size: 18px; font-weight: 600; margin: 0; }
  .panel-body { padding: 16px; }
  .muted { color: var(--muted); font-size: 14px; }
  p { margin: 0 0 12px; }
  p:last-child { margin-bottom: 0; }
  fieldset { border: 0; padding: 0; margin: 0 0 16px; }
  legend { font-weight: 600; padding: 0; margin-bottom: 8px; }
  label { display: block; font-weight: 600; margin-bottom: 4px; }
  .field { margin-bottom: 12px; }
  .form-control { font: inherit; color: var(--text); background: var(--content); border: 1px solid var(--border); border-radius: 4px;
    box-shadow: inset 0 1px 1px rgba(0,0,0,.075); height: 38px; padding: 0 8px; width: 100%; max-width: 420px; }
  .form-control:focus { outline: 2px solid var(--brand); outline-offset: -1px; }
  .check { display: flex; gap: 8px; align-items: flex-start; font-weight: 400; }
  .check input { margin-top: 4px; }
  .btn { font: inherit; color: #fff; background: var(--brand); border: 0; border-radius: 4px; padding: 8px 14px; cursor: pointer; }
  .btn:hover { filter: brightness(.92); }
  .btn:disabled { opacity: .5; cursor: default; }
  .btn-secondary { background: var(--muted); }
  .btn-danger { background: var(--danger); }
  .btn-link { font: inherit; background: none; border: 0; color: var(--brand); padding: 0; cursor: pointer; text-decoration: underline; }
  .actions { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
  .alert { border-left: 4px solid var(--brand); background: rgba(0,98,179,.08); padding: 10px 12px; margin-bottom: 12px; }
  .alert.error { border-color: var(--danger); background: rgba(217,38,56,.1); }
  .alert.warn { border-color: var(--warning); background: rgba(255,194,25,.15); }
  .alert.ok { border-color: var(--success); background: rgba(74,191,64,.12); }
  .row { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; padding: 10px 0; border-top: 1px solid var(--border); }
  .row:first-child { border-top: 1px solid var(--border); }
  .row .src, .row .dst { min-width: 0; overflow-wrap: anywhere; }
  .row .arrow { color: var(--muted); }
  .row form { margin-left: auto; }
  .status dt { font-weight: 600; margin-top: 6px; }
  .status dd { margin: 0; }
  .status .err { color: var(--danger); }
  .inline { display: inline; }
  .grid { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); align-items: end; }
  @media (max-width: 480px) { body { padding: 0; } .panel { margin-bottom: 12px; } .btn { width: 100%; } .actions { align-items: stretch; } }
</style>
</head>
<body>
<div class="panel">
  <div class="panel-heading"><h1 class="panel-title">Schuldock-Weiterleitung</h1></div>
  <div class="panel-body">
    <p>Holt neue E-Mails aus Ihrem Schuldock-Postfach per IMAP in Ihr IServ-Postfach. Die Nachrichten bleiben in Schuldock erhalten und werden dort nicht verändert.</p>
    <dl class="status">
      <dt>E-Mail-Abgleich</dt>
      <dd><?= !$hasCreds ? 'Noch nicht eingerichtet' : (empty($data['enabled']) ? 'Aus' : (empty($data['folders']) ? 'Aktiv (noch keine Ordner zugeordnet)' : 'Aktiv (alle 5 Minuten)')) ?></dd>
      <?php if ($lastRun !== null): ?>
        <dt>Zuletzt abgeglichen</dt>
        <dd><?= $h($lastRun) ?><?= $data['last_count'] !== null ? ' – ' . (int)$data['last_count'] . ' Nachricht(en) übernommen' : '' ?></dd>
      <?php endif; ?>
      <?php if (!empty($data['last_partial'])): ?>
        <dt>Hinweis</dt>
        <dd>Der letzte Abgleich wurde wegen des Zeitlimits vorzeitig beendet; verbleibende Nachrichten werden beim nächsten Lauf geholt.</dd>
      <?php endif; ?>
      <?php if (!empty($data['last_error'])): ?>
        <dt>Letzter Fehler</dt>
        <dd class="err"><?= $h($data['last_error']) ?></dd>
      <?php endif; ?>
    </dl>
  </div>
</div>

<div class="panel">
  <div class="panel-heading"><h2 class="panel-title">Zugangsdaten Schuldock</h2></div>
  <div class="panel-body">
    <?php $renderAlert('access'); ?>
    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
      <input type="hidden" name="action" value="save">
      <div class="field">
        <label for="schuldock_user">Schuldock-Benutzerkonto</label>
        <input class="form-control" id="schuldock_user" name="schuldock_user" type="text" required value="<?= $h($formUser) ?>" placeholder="z. B. soeren.schroeder">
      </div>
      <div class="field">
        <label for="password">Schuldock-Passwort</label>
        <input class="form-control" id="password" name="password" type="password" autocomplete="new-password" placeholder="<?= $hasCreds ? '•••••••• (unverändert lassen)' : '' ?>">
        <p class="muted">Wird verschlüsselt auf dem IServ gespeichert und nie angezeigt. Leer lassen, um das gespeicherte Passwort zu behalten.</p>
      </div>
      <div class="field">
        <label class="check"><input type="checkbox" name="enabled" value="1"<?= $formEnabled ? ' checked' : '' ?>> E-Mail-Abgleich aktiv</label>
        <p class="muted" style="margin: 6px 0 0 24px;">Wenn aktiv, werden neue E-Mails automatisch alle 5 Minuten und über „Jetzt synchronisieren“ aus Schuldock abgeholt. Ohne Haken werden keine E-Mails abgeholt; Zugangsdaten und Ordnerzuordnungen bleiben gespeichert.</p>
      </div>
      <button class="btn" type="submit">Speichern</button>
    </form>
  </div>
</div>

<div class="panel">
  <div class="panel-heading"><h2 class="panel-title">Ordner</h2></div>
  <div class="panel-body">
    <?php $renderAlert('folders'); ?>
    <?php if ($remoteError !== null): ?><div class="alert warn"><?= $h($remoteError) ?></div><?php endif; ?>
    <?php if ($localError !== null && $hasCreds): ?><div class="alert warn"><?= $h($localError) ?></div><?php endif; ?>

    <?php if (!$hasCreds): ?>
      <p class="muted">Bitte zuerst die Zugangsdaten speichern.</p>
    <?php else: ?>
      <?php if (!$data['folders']): ?>
        <p class="muted">Noch keine Ordner zugeordnet. Ohne Zuordnung wird nichts abgeholt.</p>
      <?php else: ?>
        <?php foreach ($data['folders'] as $i => $m): ?>
          <div class="row">
            <span class="src"><?= $h(imapUtf7Decode((string)$m['source'])) ?></span>
            <span class="arrow">→</span>
            <span class="dst"><?= $h(imapUtf7Decode((string)$m['dest'])) ?></span>
            <form method="post" class="inline">
              <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
              <input type="hidden" name="action" value="folder_remove">
              <input type="hidden" name="idx" value="<?= (int)$i ?>">
              <button class="btn-link" type="submit">Entfernen</button>
            </form>
          </div>
        <?php endforeach; ?>
      <?php endif; ?>

      <h3 class="panel-title" style="font-size: 16px; margin: 20px 0 8px;">Ordner hinzufügen</h3>
      <?php if (!$availableSources): ?>
        <p class="muted">Keine weiteren Schuldock-Ordner verfügbar. Bitte Zugangsdaten prüfen oder gespeicherte Ordner entfernen.</p>
      <?php else: ?>
        <form method="post" autocomplete="off">
          <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
          <input type="hidden" name="action" value="folder_add">
          <div class="grid">
            <div class="field">
              <label for="source">Schuldock-Ordner</label>
              <select class="form-control" id="source" name="source" required>
                <?php foreach ($availableSources as $src): ?>
                  <option value="<?= $h($src) ?>"><?= $h(imapUtf7Decode($src)) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
            <div class="field">
              <label for="dest_existing">Zielordner im IServ</label>
              <select class="form-control" id="dest_existing" name="dest_existing">
                <?php if (!$localFolders): ?><option value="">–</option><?php endif; ?>
                <?php foreach ($localFolders as $dst): ?>
                  <option value="<?= $h($dst) ?>"<?= $dst === 'INBOX' ? ' selected' : '' ?>><?= $h(imapUtf7Decode($dst)) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
            <div class="field">
              <label for="dest_new">oder neuer Ordner (unter INBOX)</label>
              <input class="form-control" id="dest_new" name="dest_new" type="text" placeholder="z. B. Schuldock" maxlength="150">
            </div>
          </div>
          <p class="muted">Wenn ein neuer Ordner angegeben wird, wird er im IServ angelegt (auch verschachtelt mit „/“) und statt der Auswahl oben verwendet.</p>
          <div class="field">
            <label class="check"><input type="checkbox" name="backfill" value="1"> Auch bereits vorhandene Nachrichten dieses Ordners übernehmen (beim ersten Abruf)</label>
          </div>
          <button class="btn" type="submit">Ordner hinzufügen</button>
        </form>
      <?php endif; ?>
    <?php endif; ?>
  </div>
</div>

<div class="panel">
  <div class="panel-heading"><h2 class="panel-title">Abgleich</h2></div>
  <div class="panel-body">
    <?php $renderAlert('sync'); ?>
    <p class="muted">Der automatische Abgleich läuft alle 5 Minuten, wenn oben „E-Mail-Abgleich aktiv“ angehakt ist. Bereits abgeholte Nachrichten werden über ihren Inhalt erkannt und nicht doppelt abgelegt.</p>
    <div class="actions">
      <form method="post" class="inline" onsubmit="var b=this.querySelector('button'); if(b.disabled) return false; b.disabled=true; b.textContent='Synchronisierung läuft …'; document.getElementById('sync-progress').hidden=false; return true;">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
        <input type="hidden" name="action" value="sync">
        <button class="btn" type="submit"<?= (!$hasCreds || empty($data['enabled']) || !$data['folders']) ? ' disabled' : '' ?>>Jetzt synchronisieren</button>
      </form>
      <form method="post" class="inline" onsubmit="return confirm('Wirklich Zugangsdaten und Einstellungen löschen? Das gespeicherte Passwort wird entfernt. Bereits abgeholte E-Mails bleiben im Postfach.');">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
        <input type="hidden" name="action" value="delete">
        <button class="btn btn-danger" type="submit">Zugangsdaten und Einstellungen löschen</button>
      </form>
    </div>
    <p id="sync-progress" class="muted" role="status" hidden style="margin-top: 10px;">Bitte warten – es werden ggf. neue Nachrichten aus Schuldock abgeholt.</p>
  </div>
</div>
</body>
</html>
