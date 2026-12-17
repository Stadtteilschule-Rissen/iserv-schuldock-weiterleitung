<?php
// Wird beim Debian-Paket von iservchk unter /etc/schuldock-weiterleitung/config.php erzeugt.
// Für eine manuelle Installation hierher kopieren (Besitzer root, Rechte 0644).
// Zugangsdaten (OAuth-Client, Cyrus-Admin) kommen per systemd LoadCredential, nicht aus dieser Datei.
return [
    // Adresse dieser Seite und des IServ
    'base_url' => 'https://iserv.example-schule.de/schuldock-weiterleitung',
    'iserv_url' => 'https://iserv.example-schule.de',

    // Schuldock-IMAP (Zugang pro Benutzer: normales Passwort, TLS)
    'schuldock_imap_host' => 'imap.mail.schuldock.de',
    'schuldock_imap_port' => 993,

    // Lokales Cyrus-IMAP im IServ (nur 127.0.0.1, AUTHENTICATE PLAIN als der jeweilige Benutzer)
    'local_imap_host' => '127.0.0.1',
    'local_imap_port' => 10143,

    // Optional: nur diese Einträge dürfen die Seite nutzen und abgleichen (leer = alle).
    // Einträge sind IServ-Benutzernamen, Gruppen (Kontoname oder Name, z. B. st-kollegium) oder Rollen (z. B. Teacher).
    'allowed_users' => [],

    // Optional: Ablage der Benutzerdaten; Standard ist $STATE_DIRECTORY bzw. /var/lib/iserv-schuldock-weiterleitung
    // 'data_dir' => '/var/lib/iserv-schuldock-weiterleitung',
];
