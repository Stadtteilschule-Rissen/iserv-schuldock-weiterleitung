<?php
declare(strict_types=1);

require_once __DIR__ . '/lib.php';

class ImapException extends RuntimeException
{
}

class ImapConnectionException extends ImapException
{
}

class ImapMessageGoneException extends ImapException
{
}

/**
 * Minimal IMAP client for the commands this package needs:
 * LOGIN, AUTHENTICATE PLAIN, LIST, EXAMINE, UID SEARCH, UID FETCH (BODY.PEEK[]),
 * CREATE and APPEND.
 */
final class ImapClient
{
    /** @var resource|null */
    private $sock;
    private int $tag = 0;
    private bool $preauthenticated = false;

    /** @param resource $sock */
    private function __construct($sock)
    {
        $this->sock = $sock;
    }

    public static function connectTls(string $host, int $port, float $timeout = 15.0): self
    {
        $context = stream_context_create([
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => $host,
                'SNI_enabled' => true,
            ],
        ]);
        $sock = @stream_socket_client("ssl://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
        if ($sock === false) {
            throw new ImapConnectionException("Verbindung zu $host fehlgeschlagen: " . ($errstr !== '' ? $errstr : "Fehler $errno"));
        }
        return self::start($sock, $timeout);
    }

    public static function connectPlain(string $host, int $port, float $timeout = 15.0): self
    {
        $sock = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
        if ($sock === false) {
            throw new ImapConnectionException("Verbindung zu $host fehlgeschlagen: " . ($errstr !== '' ? $errstr : "Fehler $errno"));
        }
        return self::start($sock, $timeout);
    }

    /** @param resource $sock */
    private static function start($sock, float $timeout): self
    {
        stream_set_timeout($sock, max(1, (int)ceil($timeout)));
        $client = new self($sock);
        $line = $client->readLine();
        if (preg_match('/^\* PREAUTH\b/i', $line)) {
            $client->preauthenticated = true;
        } elseif (!preg_match('/^\* OK\b/i', $line)) {
            $client->close();
            throw new ImapConnectionException('Ungültige IMAP-Begrüßung.');
        }
        return $client;
    }

    public function login(string $user, string $password): void
    {
        if ($this->preauthenticated) {
            return;
        }
        $tag = $this->nextTag();
        $this->send($tag, 'LOGIN ' . imapQuote($user) . ' ' . imapQuote($password));
        $this->readStatus($tag, 'Anmeldung');
    }

    public function authenticatePlain(string $authzid, string $authcid, string $password): void
    {
        if ($this->preauthenticated) {
            return;
        }
        $tag = $this->nextTag();
        $this->send($tag, 'AUTHENTICATE PLAIN');
        $sent = false;
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, '+')) {
                if ($sent) {
                    throw new ImapException('Unerwartete AUTHENTICATE-Fortsetzung.');
                }
                $sent = true;
                $this->writeAll(base64_encode("$authzid\0$authcid\0$password") . "\r\n");
                continue;
            }
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, 'Anmeldung');
                return;
            }
            if (!str_starts_with($line, '* ')) {
                throw new ImapException('Ungültige IMAP-Antwort bei der Anmeldung.');
            }
        }
    }

    /** @return list<array{name:string,flags:list<string>,delimiter:?string}> */
    public function listMailboxes(): array
    {
        $tag = $this->nextTag();
        $this->send($tag, 'LIST "" "*"');
        $out = [];
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, 'Ordnerliste');
                return $out;
            }
            if (!str_starts_with($line, '* LIST ') && !str_starts_with($line, '* LSUB ')) {
                continue;
            }
            $trimmed = rtrim($line, "\r\n");
            if (!preg_match('/^\* (?:LIST|LSUB) \(([^)]*)\) (.*)$/', $trimmed, $m)) {
                continue;
            }
            $flags = preg_split('/\s+/', trim($m[1])) ?: [];
            $rest = ltrim($m[2]);
            if ($rest === '') {
                continue;
            }
            if (str_starts_with($rest, 'NIL')) {
                $delimiter = null;
                $rest = ltrim(substr($rest, 3));
            } elseif ($rest[0] === '"') {
                [$delimiter, $rest] = self::takeQuoted($rest);
                if ($delimiter === null) {
                    continue;
                }
                $rest = ltrim($rest);
            } else {
                $sp = strpos($rest, ' ');
                if ($sp === false) {
                    continue;
                }
                $delimiter = substr($rest, 0, $sp);
                $rest = ltrim(substr($rest, $sp + 1));
            }
            if ($rest === '') {
                continue;
            }
            if (preg_match('/^\{(\d+)\}$/', $rest, $lm)) {
                $name = $this->readExact((int)$lm[1]);
                $tail = $this->readLine();
                if (trim($tail) !== '') {
                    throw new ImapException('Ungültige LIST-Antwort.');
                }
            } elseif ($rest[0] === '"') {
                [$name, $tail] = self::takeQuoted($rest);
                if ($name === null || trim($tail) !== '') {
                    continue;
                }
            } else {
                $name = trim($rest);
            }
            $out[] = ['name' => $name, 'flags' => $flags, 'delimiter' => $delimiter];
        }
    }

    /** @return array{exists:int,uidvalidity:int,uidnext:?int} */
    public function examine(string $mailbox): array
    {
        $tag = $this->nextTag();
        $this->send($tag, 'EXAMINE ' . imapQuote($mailbox));
        $exists = 0;
        $uidvalidity = null;
        $uidnext = null;
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, 'Ordner öffnen');
                break;
            }
            if (preg_match('/^\* (\d+) EXISTS\b/', $line, $m)) {
                $exists = (int)$m[1];
            }
            if (preg_match('/\[UIDVALIDITY (\d+)\]/i', $line, $m)) {
                $uidvalidity = (int)$m[1];
            }
            if (preg_match('/\[UIDNEXT (\d+)\]/i', $line, $m)) {
                $uidnext = (int)$m[1];
            }
        }
        if ($uidvalidity === null) {
            throw new ImapException('UIDVALIDITY fehlt in der IMAP-Antwort.');
        }
        return ['exists' => $exists, 'uidvalidity' => $uidvalidity, 'uidnext' => $uidnext];
    }

    /** @return list<int> */
    public function uidSearch(string $criteria): array
    {
        $tag = $this->nextTag();
        $this->send($tag, 'UID SEARCH ' . $criteria);
        $uids = [];
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, 'Suche');
                break;
            }
            if (preg_match('/^\* SEARCH\b(.*)$/i', rtrim($line, "\r\n"), $m)) {
                foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $tok) {
                    if ($tok !== '' && ctype_digit($tok)) {
                        $uids[] = (int)$tok;
                    }
                }
            }
        }
        return array_values(array_unique($uids, SORT_NUMERIC));
    }

    /**
     * Fetch raw message bytes into a temp stream without setting \Seen.
     *
     * @return array{uid:int,flags:list<string>,internaldate:?string,stream:resource,size:int}
     */
    public function fetchMessage(int $uid): array
    {
        $tag = $this->nextTag();
        $this->send($tag, "UID FETCH $uid (UID FLAGS INTERNALDATE BODY.PEEK[])");
        $targetStream = null;
        $targetSize = 0;
        $targetParsed = null;
        try {
            while (true) {
                $line = $this->readLine();
                if (str_starts_with($line, $tag . ' ')) {
                    $this->assertOk($line, 'Nachricht laden');
                    break;
                }
                if (!str_starts_with($line, '* ') || !str_contains($line, ' FETCH ')) {
                    continue;
                }
                $resp = tmpfile();
                if ($resp === false) {
                    throw new ImapConnectionException('Temporäre Datei konnte nicht angelegt werden.');
                }
                try {
                    $fragments = [];
                    $cur = $line;
                    $size = 0;
                    $hasLiteral = false;
                    while (true) {
                        if (preg_match('/\{(\d+)\}\r?\n$/', $cur, $m, PREG_OFFSET_CAPTURE)) {
                            $len = (int)$m[1][0];
                            $fragments[] = substr($cur, 0, $m[0][1]);
                            $this->readBytesToStream($len, $resp);
                            $size = $len;
                            $hasLiteral = true;
                            $cur = $this->readLine();
                        } else {
                            $fragments[] = $cur;
                            break;
                        }
                    }
                    $parsed = parseFetchMeta(implode(' ', $fragments));
                    if ($hasLiteral && $parsed['uid'] === $uid) {
                        if ($targetStream !== null) {
                            fclose($targetStream);
                        }
                        rewind($resp);
                        $targetStream = $resp;
                        $targetSize = $size;
                        $targetParsed = $parsed;
                        $resp = null;
                    }
                } finally {
                    if (is_resource($resp)) {
                        fclose($resp);
                    }
                }
            }
            if ($targetStream === null || $targetParsed === null) {
                throw new ImapMessageGoneException("Nachricht $uid konnte nicht geladen werden.");
            }
            return [
                'uid' => $uid,
                'flags' => $targetParsed['flags'],
                'internaldate' => $targetParsed['internaldate'],
                'stream' => $targetStream,
                'size' => $targetSize,
            ];
        } catch (Throwable $e) {
            if (is_resource($targetStream)) {
                fclose($targetStream);
            }
            throw $e;
        }
    }

    public function createMailbox(string $mailbox): void
    {
        $tag = $this->nextTag();
        $this->send($tag, 'CREATE ' . imapQuote($mailbox));
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                if (preg_match('/^A\d+ OK\b/i', $line) || stripos($line, '[ALREADYEXISTS]') !== false) {
                    return;
                }
                $msg = trim(preg_replace('/^A\d+ /', '', $line) ?? '');
                throw new ImapException('Ordner konnte nicht angelegt werden: ' . $msg);
            }
            if (str_starts_with($line, '+')) {
                throw new ImapException('Unerwartete Fortsetzung bei CREATE.');
            }
        }
    }

    /** @param resource $stream */
    public function appendMessage(string $mailbox, $stream, int $size, array $flags = [], ?string $internaldate = null): void
    {
        if ($size < 0) {
            throw new InvalidArgumentException('Ungültige Nachrichtengröße.');
        }
        $cmd = 'APPEND ' . imapQuote($mailbox) . ' ' . appendFlagString($flags);
        if ($internaldate !== null) {
            if (!preg_match('/^\s?\d{1,2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2} [+-]\d{4}$/', $internaldate)) {
                throw new InvalidArgumentException('Ungültiges Datum.');
            }
            $cmd .= ' ' . imapQuote($internaldate);
        }
        $cmd .= ' {' . $size . '}';
        $tag = $this->nextTag();
        $this->send($tag, $cmd);
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, '+')) {
                break;
            }
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, 'Nachricht ablegen');
                throw new ImapException('IMAP-Server hat die Nachricht nicht angenommen.');
            }
        }
        $this->writeStream($stream, $size);
        $this->writeAll("\r\n");
        $this->readStatus($tag, 'Nachricht ablegen');
    }

    public function close(): void
    {
        if (is_resource($this->sock)) {
            @fclose($this->sock);
        }
        $this->sock = null;
    }

    private function nextTag(): string
    {
        $this->tag++;
        return 'A' . $this->tag;
    }

    private function send(string $tag, string $command): void
    {
        $this->writeAll($tag . ' ' . $command . "\r\n");
    }

    private function readStatus(string $tag, string $context): string
    {
        while (true) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $this->assertOk($line, $context);
                return $line;
            }
            if (str_starts_with($line, '+')) {
                throw new ImapException("Unerwartete Fortsetzung bei $context.");
            }
        }
    }

    private function assertOk(string $line, string $context): void
    {
        if (preg_match('/^A\d+ OK\b/i', $line)) {
            return;
        }
        $msg = trim(preg_replace('/^A\d+ /', '', $line) ?? '');
        throw new ImapException("IMAP $context fehlgeschlagen: " . ($msg !== '' ? $msg : 'unbekannter Fehler'));
    }

    private function writeAll(string $data): void
    {
        if (!is_resource($this->sock)) {
            throw new ImapConnectionException('IMAP-Verbindung ist geschlossen.');
        }
        $len = strlen($data);
        $off = 0;
        while ($off < $len) {
            $n = @fwrite($this->sock, substr($data, $off));
            if ($n === false || $n === 0) {
                throw $this->ioFailure();
            }
            $off += $n;
        }
    }

    /** @param resource $stream */
    private function writeStream($stream, int $size): void
    {
        $written = 0;
        while ($written < $size) {
            $chunk = fread($stream, min(65536, $size - $written));
            if ($chunk === false || $chunk === '') {
                throw new ImapException('Nachricht konnte nicht gelesen werden.');
            }
            $this->writeAll($chunk);
            $written += strlen($chunk);
        }
    }

    /** @param resource $dest */
    private function readBytesToStream(int $len, $dest): void
    {
        $remaining = $len;
        while ($remaining > 0) {
            $chunk = @fread($this->sock, min(65536, $remaining));
            if ($chunk === false || $chunk === '') {
                throw $this->ioFailure();
            }
            if (fwrite($dest, $chunk) !== strlen($chunk)) {
                throw new ImapException('Temporäre Datei konnte nicht beschrieben werden.');
            }
            $remaining -= strlen($chunk);
        }
    }

    private function readExact(int $len): string
    {
        $out = '';
        $remaining = $len;
        while ($remaining > 0) {
            $chunk = @fread($this->sock, min(65536, $remaining));
            if ($chunk === false || $chunk === '') {
                throw $this->ioFailure();
            }
            $out .= $chunk;
            $remaining -= strlen($chunk);
        }
        return $out;
    }

    private function readLine(): string
    {
        if (!is_resource($this->sock)) {
            throw new ImapConnectionException('IMAP-Verbindung ist geschlossen.');
        }
        $line = '';
        while (!str_ends_with($line, "\n")) {
            $chunk = @fgets($this->sock, 8192);
            if ($chunk === false || $chunk === '') {
                throw $this->ioFailure();
            }
            $line .= $chunk;
            if (strlen($line) > 16777216) {
                throw new ImapConnectionException('IMAP-Antwort ist zu lang.');
            }
        }
        return $line;
    }

    private function ioFailure(): ImapConnectionException
    {
        $timedOut = false;
        if (is_resource($this->sock)) {
            $meta = stream_get_meta_data($this->sock);
            $timedOut = !empty($meta['timed_out']);
        }
        return new ImapConnectionException($timedOut ? 'Zeitüberschreitung bei der IMAP-Verbindung.' : 'IMAP-Verbindung unterbrochen.');
    }

    /** @return array{0:?string,1:string} */
    private static function takeQuoted(string $s): array
    {
        if ($s === '' || $s[0] !== '"') {
            return [null, $s];
        }
        $out = '';
        $n = strlen($s);
        for ($i = 1; $i < $n; $i++) {
            $c = $s[$i];
            if ($c === '\\') {
                if ($i + 1 >= $n) {
                    return [null, $s];
                }
                $out .= $s[++$i];
            } elseif ($c === '"') {
                return [$out, substr($s, $i + 1)];
            } else {
                $out .= $c;
            }
        }
        return [null, $s];
    }
}
