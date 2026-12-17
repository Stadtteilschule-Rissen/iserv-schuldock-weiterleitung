<?php
declare(strict_types=1);
ini_set('assert.exception', '1');
require __DIR__ . '/lib.php';
require __DIR__ . '/imap.php';

// --- IMAP modified UTF-7 ----------------------------------------------------
assert(imapUtf7Encode('Entwürfe') === 'Entw&APw-rfe');
assert(imapUtf7Decode('Entw&APw-rfe') === 'Entwürfe');
assert(imapUtf7Encode('Gelöscht') === 'Gel&APY-scht');
assert(imapUtf7Decode('Gel&APY-scht') === 'Gelöscht');
assert(imapUtf7Encode('A&B') === 'A&-B');
assert(imapUtf7Decode('A&-B') === 'A&B');
assert(imapUtf7Encode('INBOX') === 'INBOX');
assert(imapUtf7Decode('INBOX') === 'INBOX');
assert(imapUtf7Decode(imapUtf7Encode('Schuldock/Eltern & Schüler')) === 'Schuldock/Eltern & Schüler');

// --- IMAP quoting -----------------------------------------------------------
assert(imapQuote('a"b\\c') === '"a\\"b\\\\c"');
assert(imapQuote('INBOX/Archiv') === '"INBOX/Archiv"');
$threw = false;
try {
    imapQuote("bad\nname");
} catch (InvalidArgumentException $e) {
    $threw = true;
}
assert($threw);

// --- Folder validation ------------------------------------------------------
assert(validateNewFolderName('') !== null);
assert(validateNewFolderName('   ') !== null);
assert(validateNewFolderName('/Archiv') !== null);
assert(validateNewFolderName('Archiv/') !== null);
assert(validateNewFolderName('a//b') !== null);
assert(validateNewFolderName('INBOX') !== null);
assert(validateNewFolderName('inbox/Archiv') !== null);
assert(validateNewFolderName('#sieve') !== null);
assert(validateNewFolderName("bad\nname") !== null);
assert(validateNewFolderName('Schuldock') === null);
assert(validateNewFolderName('Schuldock/Eltern') === null);
assert(validateNewFolderName('Entwürfe') === null);
assert(validateNewFolderName('Schuldock 2026') === null);
assert(localMailboxForNewFolder('Schuldock') === 'INBOX/Schuldock');
assert(localMailboxForNewFolder('Schuldock/Eltern') === 'INBOX/Schuldock/Eltern');
assert(localMailboxForNewFolder('Entwürfe') === 'INBOX/Entw&APw-rfe');
assert(isValidLocalMailbox('INBOX'));
assert(isValidLocalMailbox('INBOX/Archiv'));
assert(!isValidLocalMailbox('Archiv'));

// --- Users ------------------------------------------------------------------
assert(validLocalUser('soeren.schroeder'));
assert(validLocalUser('a_b-1'));
assert(!validLocalUser(''));
assert(!validLocalUser('../x'));
assert(!validLocalUser('a/b'));
assert(!validLocalUser('.hidden'));
assert(!validLocalUser('a..b'));

// --- Access allowlist (users, groups, roles; DB lookup tested on the IServ) --
assert(normalizedAllowed([]) === []);
assert(normalizedAllowed(['allowed_users' => [' Soeren.Schroeder ', '', 'st-kollegium', 'Teacher', 'teacher']]) === ['soeren.schroeder', 'st-kollegium', 'teacher']);
assert(userAllowed([], 'soeren.schroeder'));
assert(userAllowed(['allowed_users' => ['', '  ']], 'anyone'));

// --- FETCH metadata ---------------------------------------------------------
$meta = "* 5 FETCH (UID 42 INTERNALDATE \"17-Dec-2026 10:00:00 +0100\" FLAGS (\\Seen \\Answered \\Recent \\Deleted) BODY[] )\r\n";
$p = parseFetchMeta($meta);
assert($p['uid'] === 42);
assert($p['flags'] === ['\\Seen', '\\Answered']);
assert($p['internaldate'] === '17-Dec-2026 10:00:00 +0100');
$p = parseFetchMeta('* 1 FETCH (UID 7 INTERNALDATE " 5-Dec-2026 09:11:12 -0500" FLAGS (\\Draft \\Flagged))');
assert($p['flags'] === ['\\Draft', '\\Flagged']);
assert($p['internaldate'] === ' 5-Dec-2026 09:11:12 -0500');
$p = parseFetchMeta('* 1 FETCH (FLAGS ())');
assert($p['uid'] === null && $p['flags'] === [] && $p['internaldate'] === null);
assert(parseFetchMeta('* 1 FETCH (INTERNALDATE "not a date")')['internaldate'] === null);
$p = parseFetchMeta('* 1 FETCH (uid 9 flags (\\seen \\FLAGGED))');
assert($p['uid'] === 9 && $p['flags'] === ['\\Seen', '\\Flagged']);
assert(appendFlagString(['\\Seen', '\\Recent', '\\Seen']) === '(\\Seen)');
assert(appendFlagString([]) === '()');

// --- UID cursor -------------------------------------------------------------
assert(nextUids([12, 10, 9, 12, 15], 10) === [12, 15]);
assert(nextUids([5, 6], 10) === []);
assert(initialLastUid(false, 101) === 100);
assert(initialLastUid(true, 101) === 0);
assert(initialLastUid(false, 1) === 0);
assert(initialLastUid(false, null) === 0);

// --- Storage, encryption, locking ------------------------------------------
$dir = sys_get_temp_dir() . '/schuldock-test-' . getmypid();
@mkdir($dir, 0700, true);
ensureDir($dir);
$key = encryptionKey($dir);
assert(strlen($key) === 32);
assert(encryptionKey($dir) === $key);
$enc = encryptSecret($key, 'geheimes Passwort');
assert($enc !== 'geheimes Passwort');
assert(decryptSecret($key, $enc) === 'geheimes Passwort');
assert(decryptSecret(str_repeat('x', 32), $enc) === null);
assert(decryptSecret($key, 'not base64!') === null);

$user = 'test.user';
$lock = lockUser($dir, $user, false);
assert(is_resource($lock));
assert(lockUser($dir, $user, false) === false); // second lock must fail
$data = userDefaults() + ['schuldock_user' => 'abc', 'password_enc' => $enc, 'folders' => [['source' => 'INBOX', 'dest' => 'INBOX']]];
$data['schuldock_user'] = 'abc';
saveUser($dir, $user, $data);
$loaded = loadUser($dir, $user);
assert($loaded !== null && $loaded['schuldock_user'] === 'abc');
assert((fileperms(userPaths($dir, $user)['json']) & 0777) === 0600);
// delivered log is scoped by destination
appendDelivered($dir, $user, 'INBOX/Schuldock', str_repeat('a', 64));
$hashes = loadDelivered($dir, $user);
assert(isset($hashes[deliveredKey('INBOX/Schuldock', str_repeat('a', 64))]));
assert(!isset($hashes[deliveredKey('INBOX', str_repeat('a', 64))]));

// legacy hash lines (without destination) migrate to the current destinations
file_put_contents(userPaths($dir, $user)['delivered'], str_repeat('b', 64) . "\n", FILE_APPEND);
migrateDelivered($dir, $user, ['INBOX/Schuldock', 'INBOX']);
$hashes = loadDelivered($dir, $user);
assert(isset($hashes[deliveredKey('INBOX/Schuldock', str_repeat('a', 64))]));
assert(isset($hashes[deliveredKey('INBOX/Schuldock', str_repeat('b', 64))]));
assert(isset($hashes[deliveredKey('INBOX', str_repeat('b', 64))]));
assert(!isset($hashes[deliveredKey('INBOX', str_repeat('a', 64))]));
assert(!preg_match('/^[0-9a-f]{64}$/m', (string)file_get_contents(userPaths($dir, $user)['delivered'])));
deleteUserData($dir, $user);
assert(loadUser($dir, $user) === null);
unlockUser($lock);

// stateDir respects data_dir and STATE_DIRECTORY
assert(stateDir(['data_dir' => '/tmp/x/']) === '/tmp/x');
putenv('STATE_DIRECTORY=/tmp/state1:/tmp/state2');
assert(stateDir([]) === '/tmp/state1');
putenv('STATE_DIRECTORY');

// cleanup
foreach (glob($dir . '/users/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($dir . '/users');
@unlink($dir . '/key');
@rmdir($dir);

echo "ok\n";
