# IServ Schuldock-Weiterleitung

Holt für einzelne Benutzerkonten neue E-Mails aus einem Schuldock-IServ per IMAP ab
und legt sie in frei wählbare Ordner des lokalen IServ-Postfachs. Die Nachrichten
bleiben in Schuldock unverändert erhalten (kein Löschen, keine Flags, kein „Gelesen“).

Hintergrund: Automatische Weiterleitungen im Schuldock wurden abgeschaltet. Dieses
Paket ist der Workaround: Jede:r Nutzer:in hinterlegt die eigenen Schuldock-Zugangsdaten
einmal auf einer IServ-Seite und wählt, welche Schuldock-Ordner wohin im lokalen
IServ-Postfach gespiegelt werden.

## Funktionen

- Anmeldung per IServ-OAuth (vertrauenswürdiger Client, im IServ eingeloggt = keine Abfrage)
- pro Benutzer:in eigene Schuldock-Zugangsdaten (Benutzername darf vom IServ-Namen abweichen)
- Schuldock-Passwort wird mit libsodium verschlüsselt auf dem IServ gespeichert und nie angezeigt
- Schuldock-Ordner per IMAP auflisten und einzeln zuordnen
- Zielordner im IServ auswählen oder neuen Ordner anlegen lassen (auch verschachtelt mit `/`)
- pro Zuordnung wählbar: nur neue Nachrichten oder auch bestehende Nachrichten beim ersten Abruf
- Abgleich alle 5 Minuten per systemd-Timer; zusätzlich „Jetzt synchronisieren“ per Knopfdruck
- Flags (`\Seen`, `\Answered`, `\Flagged`, `\Draft`) und Eingangsdatum werden übernommen
- Deduplizierung je Zielordner über SHA-256 des Rohmaterials (verhindert doppelte Kopien bei Neuscan/UIDVALIDITY-Wechsel)
- bestehende IServ-Installation bleibt unangetastet: kein `doveadm`, keine IServ-Datenbankänderungen

## Wie es funktioniert

- Läuft direkt auf dem IServ: PHP-Weboberfläche als systemd-Dienst, davor ein nginx-Fragment
  (`https://<iserv>/schuldock-weiterleitung/`) und ein systemd-Timer für den Abgleich.
- Schuldock wird nur lesend per IMAP über TLS erreicht (`imap.mail.schuldock.de:993`,
  `EXAMINE` + `UID FETCH BODY.PEEK[]`), Passwort-Login pro Benutzer:in.
- Lokal läuft Cyrus IMAP. Der Dienst meldet sich am internen IMAP-Port `127.0.0.1:10143`
  per `AUTHENTICATE PLAIN` als der jeweilige lokale Benutzer an (Cyrus-Admin-Passwort
  `/var/lib/iserv/pwd/cyrus.pwd`, per systemd `LoadCredential` übergeben) und nutzt
  `LIST`, `CREATE` und `APPEND`. Dadurch entstehen Ordner mit korrekten IServ-ACLs.
- Für die Freigabeliste (Benutzer, Gruppen, Rollen) liest der Dienst die IServ-Datenbank
  nur lesend über die PostgreSQL-Rolle `schuldock` (Peer-Anmeldung ohne Passwort, nur
  Spaltenrechte auf `idm_user`, `idm_group`, `idm_user_group`, `idm_role`, `idm_user_role`).
- Getestet mit IServ (Debian 12, PHP 8.5, Cyrus IMAP 3.6), Stand Dezember 2026.

## Installation als Paket (Verwaltung > Pakete)

Einmalig als root die Paketquelle eintragen (wie bei anderen IServ-Paketen):

    curl -fsSL https://apt.campus-rissen.de/key.asc | gpg --dearmor -o /usr/share/keyrings/campus-rissen.gpg
    echo "deb [signed-by=/usr/share/keyrings/campus-rissen.gpg] https://apt.campus-rissen.de stable main" \
      > /etc/apt/sources.list.d/campus-rissen.list
    apt-get update

Danach erscheint **Schuldock-Weiterleitung** in der IServ-Paketverwaltung und lässt sich
dort installieren. Das anschließende `iservchk` legt alles an: OAuth-Client, nginx-Location
`https://<iserv>/schuldock-weiterleitung/`, den Dienst `iserv-schuldock-weiterleitung`,
den Timer `iserv-schuldock-weiterleitung-sync.timer` und einmalig den Navigationseintrag
„Schuldock-Weiterleitung“ (eingebettet, für alle Benutzer:innen sichtbar; unter
Verwaltung > Navigation anpassbar).

Danach im Menü **Schuldock-Weiterleitung** öffnen, Schuldock-Benutzerkonto und -Passwort
eintragen, „E-Mail-Abgleich aktiv“ anhaken und speichern. Anschließend unter „Ordner“ die
gewünschten Schuldock-Ordner den lokalen Zielordnern zuordnen (oder einen neuen Ordner
angeben, der im IServ angelegt wird). „Auch bereits vorhandene Nachrichten übernehmen“
holt beim ersten Abgleich den kompletten Ordner; ohne Haken beginnt der Abgleich mit
Nachrichten, die nach dem Hinzufügen eintreffen.

## Konfiguration

Beim Paket wird `/etc/schuldock-weiterleitung/config.php` von `iservchk` erzeugt
(siehe `config.example.php`):

| Schlüssel | Bedeutung |
|---|---|
| `base_url` | Adresse dieser Seite, z. B. `https://<iserv>/schuldock-weiterleitung` |
| `iserv_url` | Adresse des IServ für OAuth |
| `schuldock_imap_host` / `schuldock_imap_port` | Schuldock-IMAP-Server (Standard `imap.mail.schuldock.de`, `993`) |
| `local_imap_host` / `local_imap_port` | lokaler Cyrus-IMAP (Standard `127.0.0.1`, `10143`) |
| `data_dir` | optional; Standard `$STATE_DIRECTORY` bzw. `/var/lib/iserv-schuldock-weiterleitung` |
| `allowed_users` | optional; Liste erlaubter Benutzernamen, Gruppen und Rollen (leer = alle), aus der IServ-Einstellung `SchuldockWeiterleitungAllowedUsers` |

**Zugriff einschränken:** Unter Verwaltung > Einstellungen > Modul: Schuldock-Weiterleitung
kann `Freigeschaltete Benutzerkonten, Gruppen und Rollen` auf einzelne IServ-Benutzernamen
(z. B. `soeren.schroeder`), Gruppen (Kontoname oder Name, z. B. `st-kollegium`) oder Rollen
(z. B. `Teacher`) gesetzt werden (leer = alle). Die Einträge werden ohne Unterscheidung
von Groß-/Kleinschreibung geprüft; ein Konto ist berechtigt, wenn es direkt, über eine
seiner Gruppen oder eine seiner Rollen passt. Die Liste gilt für die Seite und den
automatischen Abgleich; danach `iservchk` ausführen. Den Navigationseintrag kann man
zusätzlich unter Verwaltung > Navigation auf eine Gruppe beschränken.

Zugangsdaten stehen nicht in der config: Der OAuth-Client wird von `iservchk` nach
`/var/lib/iserv/auth/credentials/schuldock-weiterleitung.php` geschrieben, das
Cyrus-Admin-Passwort kommt aus `/var/lib/iserv/pwd/cyrus.pwd`; beides wird den
systemd-Diensten per `LoadCredential` übergeben.

## Ablage und Datenschutz

- Benutzerdaten liegen unter `/var/lib/iserv-schuldock-weiterleitung/users/<iserv-name>.json`
  (Rechte 0600, Verzeichnis 0700, nur Dienstbenutzer `schuldock` und root).
- Das Schuldock-Passwort ist mit einem Schlüssel in `/var/lib/iserv-schuldock-weiterleitung/key`
  verschlüsselt (libsodium secretbox). Für root bzw. Administrator:innen des IServ ist
  der Schlüssel lesbar; das Passwort ist also kein Geheimnis gegenüber Server-Admins.
- Benutzer:innen können ihre Zugangsdaten und Einstellungen jederzeit über „Zugangsdaten
  und Einstellungen löschen“ entfernen; bereits abgeholte E-Mails bleiben im Postfach.
- Gelöschte oder nicht mehr freigeschaltete IServ-Konten werden nicht mehr abgeglichen.
  Deren verschlüsselte Dateien unter `/var/lib/iserv-schuldock-weiterleitung/users/`
  werden nicht automatisch gelöscht und können bei Bedarf als root entfernt werden.
- Nach einer Änderung des OAuth-Clients oder von `/var/lib/iserv/pwd/cyrus.pwd`
  `systemctl restart iserv-schuldock-weiterleitung` ausführen, damit der Dienst die
  neuen systemd-Credentials liest.
- Die aus Schuldock geholten E-Mails werden lokal im IServ-Postfach abgelegt; die
  Originale verbleiben in Schuldock. Klärt Umfang und Einwilligung vorher mit der
  Datenschutzbeauftragten bzw. dem Datenschutzbeauftragten.
- Logs: `journalctl -u iserv-schuldock-weiterleitung` (Web) und
  `journalctl -u iserv-schuldock-weiterleitung-sync` (Abgleich); Passwörter und
  Mailinhalte werden nicht geloggt.
- Status Timer: `systemctl list-timers iserv-schuldock-weiterleitung-sync.timer`.

## Tests

    cat lib.php imap.php test.php | sed -e '/^require/d' -e '1!{/^<?php/d;/^declare/d}' \
      | ssh iserv php -d zend.assertions=1 -d assert.exception=1      # gibt "ok" aus

Neue Version: in `debian/changelog` eintragen, Tag `v<Version>` pushen.
`.github/workflows/release.yml` baut die `.deb` und hängt sie an das Release;
[Stadtteilschule-Rissen/apt](https://github.com/Stadtteilschule-Rissen/apt) veröffentlicht sie
innerhalb einer Stunde in der Paketquelle.

## Lizenz

MIT
