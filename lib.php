<?php
declare(strict_types=1);

// Pure helpers, per-user storage and sync logic for the Schuldock relay.

const SCHULDOCK_COPY_FLAGS = ['\\Seen', '\\Answered', '\\Flagged', '\\Draft'];

function imapQuote(string $s): string
{
    if (preg_match('/[\r\n\0]/', $s)) {
        throw new InvalidArgumentException('Ungültiges Zeichen in einer IMAP-Zeichenkette.');
    }
    return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $s) . '"';
}

// IMAP mailbox names use modified UTF-7 (RFC 3501 5.1.3), not UTF-8.
function imapUtf7Decode(string $s): string
{
    $out = '';
    $i = 0;
    $n = strlen($s);
    while ($i < $n) {
        if ($s[$i] !== '&') {
            $out .= $s[$i++];
            continue;
        }
        $j = strpos($s, '-', $i + 1);
        if ($j === false) {
            $out .= substr($s, $i);
            break;
        }
        if ($j === $i + 1) {
            $out .= '&';
            $i = $j + 1;
            continue;
        }
        $b64 = str_replace(',', '/', substr($s, $i + 1, $j - $i - 1));
        $raw = base64_decode($b64 . str_repeat('=', (4 - strlen($b64) % 4) % 4), true);
        $out .= $raw === false ? substr($s, $i, $j - $i + 1) : mb_convert_encoding($raw, 'UTF-8', 'UTF-16BE');
        $i = $j + 1;
    }
    return $out;
}

function imapUtf7Encode(string $s): string
{
    $out = '';
    $buf = '';
    $flush = static function () use (&$out, &$buf): void {
        if ($buf === '') {
            return;
        }
        $b64 = base64_encode(mb_convert_encoding($buf, 'UTF-16BE', 'UTF-8'));
        $out .= '&' . rtrim(str_replace('/', ',', $b64), '=') . '-';
        $buf = '';
    };
    foreach (mb_str_split($s, 1, 'UTF-8') as $ch) {
        $o = mb_ord($ch, 'UTF-8');
        if ($o >= 0x20 && $o <= 0x7e) {
            $flush();
            $out .= $ch === '&' ? '&-' : $ch;
        } else {
            $buf .= $ch;
        }
    }
    $flush();
    return $out;
}

/** @return array{uid:?int,flags:list<string>,internaldate:?string} */
function parseFetchMeta(string $meta): array
{
    $uid = preg_match('/\bUID (\d+)/', $meta, $m) ? (int)$m[1] : null;
    $flags = [];
    if (preg_match('/\bFLAGS \(([^)]*)\)/', $meta, $m)) {
        foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $f) {
            if (in_array($f, SCHULDOCK_COPY_FLAGS, true) && !in_array($f, $flags, true)) {
                $flags[] = $f;
            }
        }
    }
    $date = null;
    if (preg_match('/\bINTERNALDATE "([^"]*)"/', $meta, $m)
        && preg_match('/^\s?\d{1,2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2} [+-]\d{4}$/', $m[1])) {
        $date = $m[1];
    }
    return ['uid' => $uid, 'flags' => $flags, 'internaldate' => $date];
}

/** @return list<int> */
function nextUids(array $uids, int $lastUid): array
{
    $out = [];
    foreach ($uids as $u) {
        $u = (int)$u;
        if ($u > $lastUid) {
            $out[$u] = $u;
        }
    }
    sort($out, SORT_NUMERIC);
    return array_values($out);
}

function initialLastUid(bool $backfill, ?int $uidnext): int
{
    return $backfill ? 0 : max(0, ($uidnext ?? 1) - 1);
}

function appendFlagString(array $flags): string
{
    $list = [];
    foreach ($flags as $f) {
        if (in_array($f, SCHULDOCK_COPY_FLAGS, true) && !in_array($f, $list, true)) {
            $list[] = $f;
        }
    }
    return $list ? '(' . implode(' ', $list) . ')' : '()';
}

function validateNewFolderName(string $name): ?string
{
    $name = trim($name);
    if ($name === '') {
        return 'Ordnername fehlt.';
    }
    if (strlen($name) > 150) {
        return 'Ordnername ist zu lang.';
    }
    if (preg_match('/[\x00-\x1f\x7f]/', $name)) {
        return 'Ordnername enthält unzulässige Zeichen.';
    }
    if ($name[0] === '/' || str_ends_with($name, '/')) {
        return 'Ordnername darf nicht mit / beginnen oder enden.';
    }
    $parts = explode('/', $name);
    foreach ($parts as $p) {
        if ($p === '' || $p === '.' || $p === '..') {
            return 'Ungültiger Ordnername.';
        }
        if (str_starts_with($p, '#')) {
            return 'Ordnernamen mit # sind reserviert.';
        }
    }
    if (strcasecmp($parts[0], 'INBOX') === 0) {
        return 'Bitte nur den Namen unterhalb von INBOX angeben (nicht mit INBOX beginnen).';
    }
    return null;
}

function localMailboxForNewFolder(string $name): string
{
    $parts = explode('/', trim($name));
    return 'INBOX/' . implode('/', array_map(static fn(string $p): string => imapUtf7Encode($p), $parts));
}

function isValidLocalMailbox(string $name): bool
{
    return $name === 'INBOX' || str_starts_with($name, 'INBOX/');
}

function validLocalUser(string $user): bool
{
    return preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $user) === 1 && !str_contains($user, '..');
}

/** @return list<string> */
function normalizedAllowed(array $cfg): array
{
    $allowed = $cfg['allowed_users'] ?? [];
    if (!is_array($allowed)) {
        return [];
    }
    $out = [];
    foreach ($allowed as $entry) {
        if (!is_string($entry) && !is_int($entry)) {
            continue;
        }
        $entry = mb_strtolower(trim((string)$entry), 'UTF-8');
        if ($entry !== '' && !in_array($entry, $out, true)) {
            $out[] = $entry;
        }
    }
    return $out;
}

function userAllowed(array $cfg, string $user): bool
{
    $entries = normalizedAllowed($cfg);
    if (!$entries) {
        return true;
    }
    if (in_array(mb_strtolower($user, 'UTF-8'), $entries, true)) {
        return true;
    }
    return userInAllowedGroupsOrRoles($user, $entries);
}

/** @param list<string> $entries */
function userInAllowedGroupsOrRoles(string $user, array $entries): bool
{
    // IServ's PostgreSQL database, read-only peer login as role "schuldock".
    static $pdo;
    $pdo ??= new PDO(
        "pgsql:host=/run/postgresql;dbname=iserv;options='-c default_transaction_read_only=on -c statement_timeout=5000'",
        'schuldock', null,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
    );
    $json = json_encode(array_values($entries), JSON_THROW_ON_ERROR);
    $st = $pdo->prepare('select exists (
        select 1 from idm_user u
        where u."user" = ? and u.deleted is null
          and (
            exists (
              select 1 from idm_user_group ug
              join idm_group g on g.id = ug.group_id
              where ug.user_id = u.id and g.deleted is null
                and (lower(g.name) in (select json_array_elements_text(?::json))
                     or lower(to_jsonb(g)->>\'group\') in (select json_array_elements_text(?::json)))
            )
            or exists (
              select 1 from idm_user_role ur
              join idm_role r on r.id = ur.role_id
              where ur.user_id = u.id
                and lower(r.name) in (select json_array_elements_text(?::json))
            )
          )
    )');
    $st->execute([$user, $json, $json, $json]);
    return (bool)$st->fetchColumn();
}

function stateDir(array $cfg): string
{
    if (!empty($cfg['data_dir'])) {
        return rtrim((string)$cfg['data_dir'], '/');
    }
    $env = getenv('STATE_DIRECTORY');
    if ($env !== false && $env !== '') {
        return rtrim(explode(':', $env)[0], '/');
    }
    return '/var/lib/iserv-schuldock-weiterleitung';
}

function ensureDir(string $dir): void
{
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('Verzeichnis konnte nicht angelegt werden: ' . $dir);
    }
}

function usersDir(string $dataDir): string
{
    $dir = $dataDir . '/users';
    ensureDir($dataDir);
    ensureDir($dir);
    return $dir;
}

function userPaths(string $dataDir, string $user): array
{
    if (!validLocalUser($user)) {
        throw new InvalidArgumentException('Ungültiges Benutzerkonto.');
    }
    $dir = usersDir($dataDir);
    return [
        'json' => $dir . '/' . $user . '.json',
        'lock' => $dir . '/' . $user . '.lock',
        'delivered' => $dir . '/' . $user . '.delivered',
    ];
}

function encryptionKey(string $dataDir): string
{
    ensureDir($dataDir);
    $file = $dataDir . '/key';
    $fh = @fopen($file, 'c+');
    if (!$fh) {
        throw new RuntimeException('Schlüsseldatei konnte nicht geöffnet werden.');
    }
    try {
        @chmod($file, 0600);
        if (!flock($fh, LOCK_EX)) {
            throw new RuntimeException('Schlüsseldatei konnte nicht gesperrt werden.');
        }
        rewind($fh);
        $raw = stream_get_contents($fh);
        if (is_string($raw) && strlen($raw) === 32) {
            return $raw;
        }
        $key = random_bytes(32);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, $key);
        fflush($fh);
        @chmod($file, 0600);
        return $key;
    } finally {
        flock($fh, LOCK_UN);
        fclose($fh);
    }
}

function encryptSecret(string $key, string $plain): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, $key));
}

function decryptSecret(string $key, string $encoded): ?string
{
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        return null;
    }
    $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $plain = sodium_crypto_secretbox_open($cipher, $nonce, $key);
    return $plain === false ? null : $plain;
}

function userDefaults(): array
{
    return [
        'schuldock_user' => '',
        'password_enc' => null,
        'enabled' => false,
        'folders' => [],
        'last_run' => null,
        'last_error' => null,
        'last_count' => null,
        'schuldock_folders' => [],
    ];
}

function loadUser(string $dataDir, string $user): ?array
{
    $paths = userPaths($dataDir, $user);
    if (!is_file($paths['json'])) {
        return null;
    }
    $raw = file_get_contents($paths['json']);
    $data = is_string($raw) ? json_decode($raw, true) : null;
    return is_array($data) ? $data + userDefaults() : null;
}

function saveUser(string $dataDir, string $user, array $data): void
{
    $paths = userPaths($dataDir, $user);
    $tmp = $paths['json'] . '.tmp.' . bin2hex(random_bytes(4));
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    if ($json === false || file_put_contents($tmp, $json . "\n") === false) {
        @unlink($tmp);
        throw new RuntimeException('Einstellungen konnten nicht gespeichert werden.');
    }
    @chmod($tmp, 0600);
    if (!rename($tmp, $paths['json'])) {
        @unlink($tmp);
        throw new RuntimeException('Einstellungen konnten nicht gespeichert werden.');
    }
}

/** @return resource|false */
function lockUser(string $dataDir, string $user, bool $blocking = true)
{
    $paths = userPaths($dataDir, $user);
    $fh = @fopen($paths['lock'], 'c');
    if (!$fh) {
        return false;
    }
    @chmod($paths['lock'], 0600);
    if (!flock($fh, $blocking ? LOCK_EX : LOCK_EX | LOCK_NB)) {
        fclose($fh);
        return false;
    }
    return $fh;
}

/** @param resource $fh */
function unlockUser($fh): void
{
    flock($fh, LOCK_UN);
    fclose($fh);
}

/** @return array<string,true> */
function loadDelivered(string $dataDir, string $user): array
{
    $paths = userPaths($dataDir, $user);
    if (!is_file($paths['delivered'])) {
        return [];
    }
    $lines = file($paths['delivered'], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    $set = [];
    foreach ($lines ?: [] as $line) {
        if (preg_match('/^[0-9a-f]{64}$/', $line)) {
            $set[$line] = true;
        }
    }
    return $set;
}

function appendDelivered(string $dataDir, string $user, string $hash): void
{
    if (!preg_match('/^[0-9a-f]{64}$/', $hash)) {
        throw new InvalidArgumentException('Ungültiger Nachrichten-Hash.');
    }
    $paths = userPaths($dataDir, $user);
    if (file_put_contents($paths['delivered'], $hash . "\n", FILE_APPEND | LOCK_EX) === false) {
        throw new RuntimeException('Nachrichtenprotokoll konnte nicht geschrieben werden.');
    }
    @chmod($paths['delivered'], 0600);
}

function deleteUserData(string $dataDir, string $user): void
{
    $paths = userPaths($dataDir, $user);
    @unlink($paths['json']);
    @unlink($paths['delivered']);
}

/** @return list<string> */
function listUserFiles(string $dataDir): array
{
    $files = glob($dataDir . '/users/*.json') ?: [];
    $users = [];
    foreach ($files as $file) {
        $user = basename($file, '.json');
        if (validLocalUser($user)) {
            $users[] = $user;
        }
    }
    sort($users);
    return $users;
}

function loadConfigFile(): array
{
    $path = getenv('SCHULDOCK_CONFIG');
    if (!$path || !is_file($path)) {
        throw new RuntimeException('Konfiguration fehlt.');
    }
    $cfg = require $path;
    if (!is_array($cfg)) {
        throw new RuntimeException('Konfiguration ist ungültig.');
    }
    return $cfg;
}

function cyrusPassword(): string
{
    $dir = getenv('CREDENTIALS_DIRECTORY');
    if (!$dir || !is_file($dir . '/cyrus')) {
        throw new RuntimeException('Cyrus-Zugangsdaten fehlen.');
    }
    $pw = trim((string)file_get_contents($dir . '/cyrus'));
    if ($pw === '') {
        throw new RuntimeException('Cyrus-Zugangsdaten sind leer.');
    }
    return $pw;
}

function connectLocalImap(array $cfg, string $localUser, string $cyrusPassword, float $timeout = 15.0): ImapClient
{
    $host = (string)($cfg['local_imap_host'] ?? '127.0.0.1');
    $port = (int)($cfg['local_imap_port'] ?? 10143);
    $client = ImapClient::connectPlain($host, $port, $timeout);
    try {
        $client->authenticatePlain($localUser, 'cyrus', $cyrusPassword);
    } catch (Throwable $e) {
        $client->close();
        throw $e;
    }
    return $client;
}

function connectSchuldockImap(array $cfg, string $user, string $password, float $timeout = 15.0): ImapClient
{
    $host = (string)($cfg['schuldock_imap_host'] ?? 'imap.mail.schuldock.de');
    $port = (int)($cfg['schuldock_imap_port'] ?? 993);
    $client = ImapClient::connectTls($host, $port, $timeout);
    try {
        $client->login($user, $password);
    } catch (Throwable $e) {
        $client->close();
        throw $e;
    }
    return $client;
}

/** @return list<string> */
function schuldockFolderNames(ImapClient $remote): array
{
    $names = [];
    foreach ($remote->listMailboxes() as $mb) {
        $name = $mb['name'];
        if ($name === '') {
            continue;
        }
        if (in_array('\\Noselect', $mb['flags'], true) || in_array('\\NonExistent', $mb['flags'], true)) {
            continue;
        }
        if (str_contains($name, '#sieve')) {
            continue;
        }
        $names[$name] = true;
    }
    $list = array_keys($names);
    usort($list, static function (string $a, string $b): int {
        if ($a === 'INBOX') {
            return -1;
        }
        if ($b === 'INBOX') {
            return 1;
        }
        return strnatcasecmp($a, $b);
    });
    return $list;
}

/** @return list<string> */
function localFolderNames(ImapClient $local): array
{
    $names = [];
    foreach ($local->listMailboxes() as $mb) {
        $name = $mb['name'];
        if (!isValidLocalMailbox($name) || str_contains($name, '#sieve')) {
            continue;
        }
        if (in_array('\\Noselect', $mb['flags'], true) || in_array('\\NonExistent', $mb['flags'], true)) {
            continue;
        }
        $names[$name] = true;
    }
    $list = array_keys($names);
    usort($list, static function (string $a, string $b): int {
        if ($a === 'INBOX') {
            return -1;
        }
        if ($b === 'INBOX') {
            return 1;
        }
        return strnatcasecmp($a, $b);
    });
    return $list;
}

/** @return array<string,true> */
function folderSet(array $names): array
{
    return array_fill_keys($names, true);
}

/** @param array<string,true> $existing */
function ensureLocalFolder(ImapClient $local, string $mailbox, array &$existing): void
{
    if (!isValidLocalMailbox($mailbox)) {
        throw new RuntimeException('Ungültiger Zielordner: ' . $mailbox);
    }
    if (isset($existing[$mailbox])) {
        return;
    }
    $parts = explode('/', $mailbox);
    array_shift($parts);
    $prefix = 'INBOX';
    foreach ($parts as $part) {
        $prefix .= '/' . $part;
        if (!isset($existing[$prefix])) {
            $local->createMailbox($prefix);
            $existing[$prefix] = true;
        }
    }
}

/**
 * Fetch new messages for one user, store progress and return [delivered, error].
 * The caller must hold the user lock.
 */
function syncUser(string $dataDir, string $localUser, array $cfg, array &$data, string $cyrusPassword, int $timeBudget = 90, ?callable $log = null): array
{
    if (!class_exists('ImapClient')) {
        require_once __DIR__ . '/imap.php';
    }
    $start = microtime(true);
    $delivered = 0;
    $remote = null;
    $local = null;
    $log ??= static function (string $line): void {
    };

    $finishError = static function (string $msg) use (&$data, $dataDir, $localUser, &$delivered): array {
        $data['last_run'] = date('Y-m-d H:i:s');
        $data['last_error'] = mb_substr($msg, 0, 500);
        $data['last_count'] = $delivered;
        saveUser($dataDir, $localUser, $data);
        return ['delivered' => $delivered, 'error' => $data['last_error']];
    };

    if (empty($data['schuldock_user']) || empty($data['password_enc'])) {
        return $finishError('Zugangsdaten fehlen.');
    }
    if (empty($data['folders'])) {
        $data['last_run'] = date('Y-m-d H:i:s');
        $data['last_error'] = null;
        $data['last_count'] = 0;
        saveUser($dataDir, $localUser, $data);
        return ['delivered' => 0, 'error' => null];
    }

    try {
        ensureDir($dataDir);
        $key = encryptionKey($dataDir);
        $password = decryptSecret($key, (string)$data['password_enc']);
        if ($password === null) {
            return $finishError('Gespeichertes Passwort konnte nicht entschlüsselt werden. Bitte erneut eingeben.');
        }
        $remote = connectSchuldockImap($cfg, (string)$data['schuldock_user'], $password, 15.0);
        $local = connectLocalImap($cfg, $localUser, $cyrusPassword, 15.0);
        $existing = folderSet(localFolderNames($local));
        $deliveredSet = loadDelivered($dataDir, $localUser);

        foreach ($data['folders'] as &$mapping) {
            if (microtime(true) - $start >= $timeBudget) {
                break;
            }
            $source = (string)($mapping['source'] ?? '');
            $dest = (string)($mapping['dest'] ?? '');
            if ($source === '' || !isValidLocalMailbox($dest)) {
                throw new RuntimeException('Ungültige Ordnerzuordnung.');
            }
            $info = $remote->examine($source);
            $uidvalidity = (int)$info['uidvalidity'];
            $state = $mapping['state'] ?? null;
            if (!is_array($state) || (int)($state['uidvalidity'] ?? -1) !== $uidvalidity) {
                if (is_array($state)) {
                    // UIDVALIDITY changed: scan again; delivered hashes suppress duplicates.
                    $lastUid = 0;
                } else {
                    $uidnext = $info['uidnext'];
                    if ($uidnext === null) {
                        $all = $remote->uidSearch('ALL');
                        $uidnext = ($all ? max($all) : 0) + 1;
                    }
                    $lastUid = initialLastUid(!empty($mapping['backfill']), (int)$uidnext);
                }
                $mapping['state'] = ['uidvalidity' => $uidvalidity, 'last_uid' => $lastUid];
                saveUser($dataDir, $localUser, $data);
            } else {
                $lastUid = (int)$state['last_uid'];
            }

            $uids = $lastUid > 0
                ? nextUids($remote->uidSearch('UID ' . ($lastUid + 1) . ':*'), $lastUid)
                : nextUids($remote->uidSearch('ALL'), 0);
            $log("$localUser: $source -> $dest: " . count($uids) . ' neue Nachricht(en)');

            foreach ($uids as $uid) {
                if (microtime(true) - $start >= $timeBudget) {
                    break 2;
                }
                $msg = $remote->fetchMessage($uid);
                try {
                    rewind($msg['stream']);
                    $ctx = hash_init('sha256');
                    hash_update_stream($ctx, $msg['stream']);
                    $hash = hash_final($ctx);
                    if (isset($deliveredSet[$hash])) {
                        $mapping['state']['last_uid'] = $uid;
                        saveUser($dataDir, $localUser, $data);
                        continue;
                    }
                    ensureLocalFolder($local, $dest, $existing);
                    rewind($msg['stream']);
                    $local->appendMessage($dest, $msg['stream'], (int)$msg['size'], $msg['flags'], $msg['internaldate']);
                    appendDelivered($dataDir, $localUser, $hash);
                    $deliveredSet[$hash] = true;
                    $mapping['state']['last_uid'] = $uid;
                    $delivered++;
                    saveUser($dataDir, $localUser, $data);
                } finally {
                    if (is_resource($msg['stream'])) {
                        fclose($msg['stream']);
                    }
                }
            }
        }
        unset($mapping);
        $data['last_run'] = date('Y-m-d H:i:s');
        $data['last_error'] = null;
        $data['last_count'] = $delivered;
        saveUser($dataDir, $localUser, $data);
        return ['delivered' => $delivered, 'error' => null];
    } catch (Throwable $e) {
        return $finishError($e->getMessage());
    } finally {
        if ($remote) {
            $remote->close();
        }
        if ($local) {
            $local->close();
        }
    }
}
