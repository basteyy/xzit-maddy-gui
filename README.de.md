# xzit maddy gui

Weboberfläche für den Mailserver [maddy](https://maddy.email) unter Ubuntu, auf Deutsch und Englisch, hell und dunkel.
Projektseite: <https://maddy-gui.xzit.de> · Lizenz: GPLv3 · [English manual](README.md)

Du verwaltest damit Postfächer, Aliase, Domains, DKIM, DNS, Statistik, Warteschlange, Firewall und Backups im Browser. Die Oberfläche läuft auf Port 8088 mit HTTPS.

## Inhalt

1. [Voraussetzungen](#voraussetzungen)
2. [Installation](#installation)
3. [Erste Schritte](#erste-schritte)
4. [Funktionen im Einzelnen](#funktionen-im-einzelnen)
5. [Betrieb hinter nginx oder Caddy](#betrieb-hinter-nginx-oder-caddy)
6. [Aussehen anpassen und minimieren](#aussehen-anpassen-und-minimieren)
7. [Kommandozeile](#kommandozeile)
8. [Update und Deinstallation](#update-und-deinstallation)
9. [Wenn etwas nicht klappt](#wenn-etwas-nicht-klappt)
10. [Aufbau und Sicherheit](#aufbau-und-sicherheit)
11. [Bekannte Grenzen](#bekannte-grenzen)

## Voraussetzungen

- Ubuntu 22.04 oder 24.04 mit systemd, Prozessor amd64 oder arm64
- Root-Rechte über `sudo`
- maddy ab Version 0.9 als systemd-Dienst. Fehlt es, installiert das Skript es auf Wunsch mit. maddy in Docker wird nicht unterstützt.
- Ein Servername wie `mail.example.org`, dessen DNS-Eintrag auf den Server zeigt

## Installation

```bash
curl -fLO https://maddy-gui.xzit.de/download/xzit-maddy-gui-1.0.0.zip
sudo apt install -y unzip && unzip xzit-maddy-gui-1.0.0.zip
cd xzit-maddy-gui-1.0.0
sudo ./install.sh
```

Das Skript fragt nach allem, was es nicht selbst herausfindet. Am Ende zeigt es Adresse, Namen und Startpasswort des ersten Superadmins.

**maddy ist schon installiert:** Postfächer, Mails und Einstellungen bleiben unverändert. Das Skript ergänzt `maddy.conf` um die Zeilen für Schalter und Aliase. maddy prüft die neue Fassung vorher, die alte liegt danach in `/etc/maddy/xzit-maddy-gui/conf-history/`. Mit `--no-integrate` lässt das Skript die Datei in Ruhe.

**Frischer Server ohne Rückfragen:**

```bash
sudo ./install.sh --yes --with-maddy \
  --hostname mail.example.org --domain example.org \
  --cert-email du@example.org
```

| Option | Bedeutung |
|---|---|
| `--port 8088` | Port der Oberfläche |
| `--admin NAME`, `--admin-email ADRESSE` | erster Superadmin |
| `--with-maddy`, `--no-maddy` | maddy ohne Rückfrage installieren oder nie |
| `--hostname`, `--domain` | Servername und erste Maildomain für ein neues maddy |
| `--cert-email ADRESSE` | Let's-Encrypt-Zertifikat holen. Du stimmst damit den Nutzungsbedingungen von Let's Encrypt zu. Port 80 muss frei sein. |
| `--maddy-version 0.9.8` | bestimmte maddy-Version statt der neuesten |
| `--maddy-archive DATEI` | selbst heruntergeladenes `maddy-*-linux-musl.tar.zst` verwenden |
| `--no-integrate` | `maddy.conf` nicht ändern |
| `--yes` | keine Fragen stellen |

Das Zertifikat kannst du auch später holen:

```bash
sudo /opt/xzit-maddy-gui/bin/get-certificate mail.example.org du@example.org
```

## Erste Schritte

1. Öffne `https://mail.example.org:8088` und melde dich an. Bei einem selbst signierten Zertifikat warnt der Browser.
2. Ändere das Startpasswort. Die Oberfläche fragt sofort danach.
3. Richte unter **Mein Konto** den zweiten Faktor ein und bewahre die Wiederherstellungscodes außerhalb des Servers auf.
4. Lege unter **Postfächer** als Erstes `postmaster` an. Dorthin gehen Fehlermeldungen.
5. Starte die **DNS-Prüfung** und trage fehlende Einträge bei deinem DNS-Anbieter ein. Der PTR-Eintrag kommt vom Serveranbieter.
6. Schalte die **Firewall** ein. SSH und die Oberfläche bleiben dabei offen, die Mail-Ports öffnest du auf derselben Seite.
7. Aktiviere unter **Backups** die nächtliche Sicherung.

## Funktionen im Einzelnen

### Empfang und Versand schalten

Es gibt die Schalter für den ganzen Server, pro Domain und pro Postfach.

| Ebene | Empfang aus | Versand aus |
|---|---|---|
| Ganzer Server | vorübergehende Absage (451), fremde Server versuchen es erneut | vorübergehende Absage (451) |
| Domain oder Postfach | endgültige Absage (550), der Absender erhält eine Fehlermeldung | endgültige Absage (550) |

- Die Änderung gilt sofort. maddy lädt dafür seine Konfiguration neu, Verbindungen bleiben bestehen. Ältere maddy-Versionen als 0.9 werden neu gestartet.
- „Versand aus“ hindert Postfächer am Abschicken. Mails, die schon in der Warteschlange liegen, und Weiterleitungen gehen trotzdem hinaus. Lösche sie bei Bedarf unter **Warteschlange**.
- Ist der Versand eines Postfachs aus, sind auch alle Aliase gesperrt, die darauf zeigen. Bei einem gemeinsamen Alias kann dann niemand mit dieser Absenderadresse senden.
- Ist der Empfang eines Postfachs aus, bekommen die übrigen Ziele eines gemeinsamen Alias ihre Mails weiterhin.

### Aliase und Weiterleitungen

Ein Alias geht an beliebig viele Ziele, auch auf fremden Servern. Soll ein Postfach eine Kopie behalten, trage seine eigene Adresse mit als Ziel ein. Einträge aus `/etc/maddy/aliases` gelten weiter und werden nur angezeigt.

Weiterleitungen nach außen behalten den ursprünglichen Absender. Manche Anbieter stufen sie deshalb als Spam ein.

### Domains und DKIM

Eine neue Domain bekommt automatisch einen DKIM-Schlüssel. Der fertige TXT-Eintrag steht hinter **DKIM-Schlüssel**, auch in der Schreibweise für BIND. Entfernen lässt sich eine Domain erst, wenn sie keine Postfächer mehr hat. Die Hauptdomain (`$(primary_domain)`) bleibt immer erhalten.

### Statistik und Mailverlauf

Die Zahlen stammen aus dem Systemprotokoll (journald). Beim ersten Start wertet die Oberfläche die letzten 30 Tage aus, soweit sie dort noch vorhanden sind. Die Zähler pro Tag, Domain und Postfach bleiben dauerhaft erhalten.

Der Mailverlauf enthält Absender, Empfänger, IP-Adresse und Zustellstatus, aber weder Betreff noch Inhalt. Einträge werden nach 30 Tagen gelöscht. Die Frist änderst du unter **Einstellungen, Mailserver**, mit 0 schaltest du den Verlauf ab. Das sind personenbezogene Daten, nimm sie also in deine Datenschutzunterlagen auf.

### DNS-Prüfung

Geprüft werden A, AAAA, PTR und TLSA des Mailservers, sein Zertifikat und ob ausgehende Verbindungen auf Port 25 möglich sind. Pro Domain folgen MX, SPF, DKIM, DMARC, MTA-STS und TLS-RPT.

- Die Fragen gehen an 1.1.1.1 und 9.9.9.9, änderbar unter **Einstellungen, Mailserver**.
- Für den Test von Port 25 öffnet der Server kurz eine Verbindung zum Mailserver von gmail.com. Es wird keine Mail verschickt.
- Steht der Server hinter NAT, trage seine öffentliche IP-Adresse unter **Einstellungen, Mailserver** ein.

### Firewall

Die Seite verwaltet `ufw`. Beim Einschalten bleiben die Ports von SSH und der Oberfläche offen. Die letzte Regel, die einen dieser Ports offen hält, lässt sich nicht löschen.

### Backups

Ein Backup enthält Konfiguration, Zugänge, Aliase, DKIM-Schlüssel, die Daten der Oberfläche und auf Wunsch alle Mails. Es liegt in `/var/backups/xzit-maddy-gui/`. Lade es zusätzlich herunter, denn bei einem Plattenschaden ist es sonst mit verloren.

- Automatische Backups starten nach 02:30 Uhr.
- Beim Wiederherstellen legt die Oberfläche den bisherigen Stand unter `/var/lib/maddy/before-restore-…` und `/etc/maddy/.before-restore-…` ab. Lösche diese Ordner, wenn alles funktioniert.
- Scheitert die Wiederherstellung, wird sie rückgängig gemacht.

Backups enthalten Passwort-Hashes und private Schlüssel.

### Admins, Rollen und zweiter Faktor

| | Admin | Superadmin |
|---|---|---|
| Postfächer, Aliase, Domains, Schalter, Statistik, DNS, Warteschlange, Protokoll, maddy neu starten | ja | ja |
| Adminkonten, Firewall, Backups, Einstellungen, Änderungsprotokoll | nein | ja |

Jeder Admin kann eine Authenticator-App, Codes per E-Mail oder beides einrichten. Für Codes per E-Mail muss ein Superadmin vorher unter **Einstellungen, Anmeldecodes** den Versand einrichten, am einfachsten mit **Automatisch einrichten**. Nimm für die Codes eine Adresse, die nicht auf diesem Server liegt.

## Betrieb hinter nginx oder Caddy

Vorlagen: `deploy/nginx.conf.example` und `deploy/Caddyfile.example`. Stelle unter **Einstellungen, Zugang** ein:

- Nur auf dieser Adresse erreichbar: `127.0.0.1`
- Verschlüsselung: Aus, ein Proxy verschlüsselt
- Vertrauenswürdige Proxys: `127.0.0.1, ::1`

Der Proxy muss den `Host`-Header weitergeben, sonst lehnt die Oberfläche Änderungen ab.

## Aussehen anpassen und minimieren

Bootstrap liegt unverändert in `web/vendor/bootstrap/`. Alle Anpassungen stehen in `web/css/custom.css`, Farben als CSS-Variablen am Anfang der Datei. Symbole und Schriften liegen ebenfalls lokal.

- **Kleine Änderungen:** unter **Einstellungen, Oberfläche, Eigenes CSS**. Sie überstehen Updates und werden automatisch minimiert. Beispiel für eine andere Hauptfarbe: `:root { --x-key: #7a1f5c; --x-key-hover: #5e1747; }`
- **Dateien bearbeiten:** in `/opt/xzit-maddy-gui/web/`. Schalte vorher **Minimierte Dateien ausliefern** aus, um Änderungen direkt zu sehen, und klicke am Schluss auf **Neu minimieren**. Ein Update überschreibt diese Dateien.
- **Weitere Dateien:** in `web/assets.json` eintragen. Die Reihenfolge dort ist die Ladereihenfolge.
- **Texte und Sprachen:** alle Texte stehen in `web/js/i18n.js`.

## Kommandozeile

```text
sudo xzit-maddy-gui admin list
sudo xzit-maddy-gui admin create NAME --role admin --email ADRESSE
sudo xzit-maddy-gui admin passwd NAME        neues Passwort setzen
sudo xzit-maddy-gui admin reset-2fa NAME     zweiten Faktor abschalten
sudo xzit-maddy-gui admin enable NAME        gesperrtes Konto freigeben
sudo xzit-maddy-gui admin delete NAME
sudo xzit-maddy-gui integrate                Zeilen in maddy.conf einfügen
sudo xzit-maddy-gui minify                   CSS und JavaScript neu minimieren
sudo xzit-maddy-gui backup [--no-mail]
sudo xzit-maddy-gui restore DATEI [--with-gui]
```

**Ausgesperrt?** `admin passwd` setzt das Passwort neu, `admin reset-2fa` entfernt den zweiten Faktor.

## Update und Deinstallation

**Update:** neue ZIP-Datei entpacken und `sudo ./install.sh` ausführen. Konten, Einstellungen und Statistik bleiben erhalten.

**Deinstallation:** `sudo /opt/xzit-maddy-gui/bin/uninstall.sh`, mit `--purge` auch Konten und Einstellungen. maddy, Postfächer, Aliase und Backups bleiben. Die Zeilen in `maddy.conf` stören nicht. Willst du sie entfernen, kopiere die passende Fassung aus `/etc/maddy/xzit-maddy-gui/conf-history/` zurück und starte maddy neu.

## Wenn etwas nicht klappt

| Problem | Lösung |
|---|---|
| Seite nicht erreichbar | `systemctl status xzit-maddy-gui`, danach Port in der Firewall des Serveranbieters freigeben |
| „Der Hilfsdienst läuft nicht“ | `systemctl restart xzit-maddy-gui-helper`, Grund mit `journalctl -u xzit-maddy-gui-helper` |
| „maddy hat die neue Konfiguration abgelehnt“ | Die Meldung nennt den Grund, oft ein fehlendes Zertifikat. Prüfe mit `sudo -u maddy maddy verify-config` |
| „maddy.conf weicht vom üblichen Aufbau ab“ | Unter **Einstellungen, Mailserver** stehen die Abschnitte zum Einfügen von Hand |
| Statistik bleibt leer | maddy muss nach stderr oder syslog protokollieren. Das ist der Standard. Prüfe eine Zeile `log` in `maddy.conf` |
| Mails kommen nicht hinaus | **Warteschlange** zeigt den Grund. Bei Zeitüberschreitungen sperrt der Anbieter meist Port 25 |
| „Zu viele Fehlversuche“ | 15 Minuten warten oder `sudo systemctl restart xzit-maddy-gui` |

## Aufbau und Sicherheit

```text
Browser ── HTTPS 8088 ──> xzit-maddy-gui (Benutzer maddygui, keine Root-Rechte)
                              │ Unix-Socket, nur für maddygui
                              v
                          xzit-maddy-gui-helper (root, feste Liste von Aktionen)
                              │
                              v
                          maddy, systemctl, ufw, sqlite3
```

- Passwörter der Admins: PBKDF2-SHA-256 mit 600.000 Runden. Postfach-Passwörter speichert maddy selbst mit bcrypt.
- Sitzungen: Cookie mit `HttpOnly`, `Secure` und `SameSite=Strict`, dazu CSRF-Schutz und eine strenge Content Security Policy
- Anmeldung: Sperre für 15 Minuten nach 5 Fehlversuchen pro Konto und IP-Adresse oder 20 pro IP-Adresse
- Wer die Weboberfläche vollständig übernimmt, kann die Mail verwalten und Backups auslesen, bekommt aber keine beliebigen Root-Befehle. Öffne den Port deshalb nur für die Adressen, die ihn brauchen, zum Beispiel mit einer Firewall-Regel „nur von dieser IP“.

| Pfad | Inhalt |
|---|---|
| `/opt/xzit-maddy-gui/` | Programm und Webdateien |
| `/etc/xzit-maddy-gui/web/config.json` | Einstellungen der Oberfläche |
| `/etc/xzit-maddy-gui/helper.json` | Pfade für den Hilfsdienst, nur für root |
| `/var/lib/xzit-maddy-gui/` | Adminkonten, Statistik, Änderungsprotokoll |
| `/etc/maddy/xzit-maddy-gui/` | Aliase, Schalter, frühere Fassungen von `maddy.conf` |
| `/var/backups/xzit-maddy-gui/` | Backups |

**Selbst bauen:** Mit Go ab 1.24 erzeugt `./build.sh` beide Programmdateien neu. Weitere Pakete sind nicht nötig.

## Bekannte Grenzen

- Version 1.0.0 wurde mit dem Konfigurationsparser, dem Datenbankschema und dem Protokollformat von maddy 0.9.8 in einem Prüfstand getestet, aber noch nicht auf einem laufenden Mailserver. Probiere sie zuerst auf einem Testserver aus und mache vorher ein Backup.
- Backups und Postfachgrößen funktionieren nur mit SQLite, nicht mit PostgreSQL.
- Domains mit Umlauten gibst du in der Form `xn--…` ein.
- Steht in einer von Hand gepflegten Aliasliste ein gesperrtes Postfach, wird nur dessen Kopie verworfen.
