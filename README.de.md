# maddy xzitgui

Weboberfläche für den Mailserver [maddy](https://maddy.email) unter Ubuntu, auf Deutsch und Englisch, hell und dunkel.
Projektseite: <https://maddy.xzit.de> · Lizenz: GPLv3 · [English manual](README.md)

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
curl -fLO https://maddy.xzit.de/download/maddy-xzitgui-1.0.0.zip
sudo apt install -y unzip && unzip maddy-xzitgui-1.0.0.zip
cd maddy-xzitgui-1.0.0
sudo ./install.sh
```

Das Skript fragt nach allem, was es nicht selbst herausfindet. Am Ende zeigt es Adresse, Namen und Startpasswort des ersten Superadmins.

**maddy ist schon installiert:** Postfächer, Mails und Einstellungen bleiben unverändert. Das Skript ergänzt `maddy.conf` um die Zeilen für Schalter, Aliase und App-Passwörter. maddy prüft die neue Fassung vorher, die alte liegt danach in `/etc/maddy/xzitgui/conf-history/`. Mit `--no-integrate` lässt das Skript die Datei in Ruhe.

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
sudo /opt/maddy-xzitgui/bin/get-certificate mail.example.org du@example.org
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

### Passwörter und App-Passwörter

- Ein geändertes Postfach-Passwort gilt sofort. maddy liest es bei jeder Anmeldung neu, ein Neustart ist nicht nötig.
- Zusätzlich kann jedes Postfach bis zu 10 App-Passwörter haben, zum Beispiel eines pro Gerät. Du legst sie unter **Postfächer** an: Klick auf **App-Passwörter** unter der Adresse oder auf das Handy-Symbol. Geht ein Gerät verloren, löschst du nur dessen Passwort.
- Ein App-Passwort gilt für Empfang und Versand (IMAP und SMTP) genau eines Postfachs. Gib es mit den Bindestrichen ein.
- Neue und gelöschte App-Passwörter wirken innerhalb von 30 Sekunden. Eine schon offene Verbindung endet erst, wenn das Gerät sie trennt oder maddy neu startet.
- Änderst du das Postfach-Passwort, bleiben die App-Passwörter gültig. Löschst du das Postfach, verschwinden sie mit.

### Eigener Bereich für Postfachbesitzer

Wer ein Postfach hat, meldet sich auf derselben Seite mit seiner E-Mail-Adresse und dem Postfach-Passwort an. Er sieht nur das eigene Postfach. Mit einem App-Passwort kommt man nicht hinein, damit ein verlorenes Gerät nicht das ganze Postfach übernehmen kann.

| Reiter | Was dort geht |
|---|---|
| Postfach | belegter Speicher, Angaben für das Mailprogramm, Wegwerfadressen, erlaubte Absenderadressen |
| Sicherheit | App-Passwörter, Postfach-Passwort, zweiter Faktor, andere Sitzungen beenden |
| Weiterleitung | Mails an bis zu fünf Adressen schicken, mit oder ohne Kopie im Postfach |
| Filter | Absender blockieren, Mails in Ordner sortieren |
| Verlauf | sehen, ob eine Mail zugestellt, abgewiesen oder als Spam erkannt wurde |

Ein geändertes Passwort oder ein gelöschtes Postfach beendet alle anderen Sitzungen sofort. Ein Superadmin kann den eigenen Bereich unter **Einstellungen, Zugang** mit **Postfächer dürfen sich hier anmelden** ausschalten. Weiterleitungen und Filter, die schon eingerichtet sind, laufen dann weiter.

**Wegwerfadressen.** `anna+shop@example.org` landet ohne Einrichtung im Postfach `anna@example.org`, das Wort hinter dem Plus ist frei wählbar. Gibt ein Shop die Adresse weiter, erkennst du das am Empfänger. Mit einer Sortierregel „Empfänger enthält anna+shop“ geht dann nur diese Adresse in den Spam-Ordner. Manche Webseiten lehnen das Plus ab, und die richtige Adresse bleibt lesbar. Wer sie ganz verbergen will, braucht einen Alias, den ein Admin anlegt und später wieder löscht. Die Funktion hängt an der Zeile `optional_step regexp "(.+)\+(.+)@(.+)" "$1@$3"`, die in der mitgelieferten `maddy.conf` steht. Fehlt sie, zeigt die Oberfläche den Abschnitt nicht an.

**Weiterleitung.** Zum Speichern ist das Postfach-Passwort nötig. Admins sehen jede Weiterleitung unter **Postfächer** und **Aliase**. Unter **Einstellungen, Zugang** lässt sich das Weiterleiten an fremde Adressen verbieten, bestehende Weiterleitungen nach außen enden dann sofort.

- Lass die Kopie im Postfach eingeschaltet. Lehnt das Ziel eine Mail ab, ist sie sonst verloren, denn maddy schickt keine Fehlermeldung an fremde Absender. Mit Kopie steht die gescheiterte Weiterleitung im Verlauf.
- Mails, die maddy als Spam erkennt, gehen nie an fremde Server.
- Hat ein Admin für die Adresse schon einen gleichnamigen Alias angelegt, kann der Besitzer ihn nur ansehen.

**Filter.** Sie gelten ab der nächsten Mail. Blockierte Absender landen im Spam-Ordner. Danach entscheidet die erste passende Sortierregel. Gesucht wird in Absender, Betreff oder Empfänger, beim Empfänger zählen die Felder An und Cc. Fehlende Ordner legt die Oberfläche an. Zeigt ein Mailprogramm einen neuen Ordner nicht, muss er dort abonniert werden. Löscht jemand den Ordner später, bleiben die Mails im Posteingang. Was maddy selbst als Spam erkennt, geht immer in den Spam-Ordner. Filter wirken nur auf das Postfach, die Weiterleitung passiert vorher.

**Zweiter Faktor.** Er schützt nur diese Weboberfläche. Mailprogramme können keinen Code abfragen, dort reicht weiter das Postfach-Passwort oder ein App-Passwort. Sind Handy und Wiederherstellungscodes verloren, schaltet ein Admin den zweiten Faktor unter **Postfächer** aus.

**Verlauf.** Er zeigt nur Mails von und an die eigenen Adressen, ohne IP-Adressen und ohne andere Empfänger. Bekommt jemand eine Adresse, die vorher einem anderen gehörte, sieht er dessen alte Einträge nicht.

### Empfang und Versand schalten

Es gibt die Schalter für den ganzen Server, pro Domain und pro Postfach.

| Ebene | Empfang aus | Versand aus |
|---|---|---|
| Ganzer Server | vorübergehende Absage (451), fremde Server versuchen es erneut | vorübergehende Absage (451) |
| Domain oder Postfach | endgültige Absage (550), der Absender erhält eine Fehlermeldung | endgültige Absage (550) |

- maddy übernimmt die Änderung innerhalb von 30 Sekunden. Es wird dafür nicht neu gestartet, Verbindungen bleiben bestehen.
- „Versand aus“ hindert Postfächer am Abschicken. Mails, die schon in der Warteschlange liegen, und Weiterleitungen gehen trotzdem hinaus. Lösche sie bei Bedarf unter **Warteschlange**.
- Ist der Versand eines Postfachs aus, sind auch alle Aliase gesperrt, die darauf zeigen. Bei einem gemeinsamen Alias kann dann niemand mit dieser Absenderadresse senden.
- Ist der Empfang eines Postfachs aus, bekommen die übrigen Ziele eines gemeinsamen Alias ihre Mails weiterhin.

### Aliase und Weiterleitungen

Ein Alias geht an beliebig viele Ziele, auch auf fremden Servern. Soll ein Postfach eine Kopie behalten, trage seine eigene Adresse mit als Ziel ein. Postfächer, an die ein Alias geht, dürfen mit dieser Adresse auch senden, zum Beispiel als `info@example.org`. Dafür legt man sie im Mailprogramm als weitere Identität an. Willst du das nicht, schalte im Alias **Ziele dürfen mit dieser Adresse senden** aus. Einträge aus `/etc/maddy/aliases` gelten weiter und werden nur angezeigt.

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

### MTA-STS

Mit MTA-STS sagst du anderen Mailservern, dass sie nur verschlüsselt und nur an deinen Server zustellen dürfen. Dafür müssen sie eine kleine Textdatei unter `https://mta-sts.example.org/.well-known/mta-sts.txt` abrufen können. Die Oberfläche liefert diese Datei selbst auf Port 443 aus und holt das Zertifikat dafür bei Let's Encrypt.

1. Öffne **MTA-STS**, wähle die Domain und klicke auf **Veröffentlichen**. Der Vorschlag passt für den Anfang.
2. Ein Superadmin akzeptiert einmal die Bedingungen von Let's Encrypt und öffnet Port 443 mit den Schaltflächen auf der Seite. Hat dein Serveranbieter eine eigene Firewall, öffne Port 443 auch dort.
3. Lege den CNAME an. Er zeigt auf deinen Mailserver und muss danach nie mehr geändert werden:

   ```text
   mta-sts.example.org.   CNAME   mail.example.org.
   ```

4. Klicke auf **Jetzt prüfen**. Die Oberfläche fragt die Nameserver deiner Domain direkt, ein neuer Eintrag ist also sofort sichtbar. Das Zertifikat kommt danach von selbst und wird rechtzeitig erneuert.
5. Lege zuletzt den TXT-Eintrag an, den die Seite zeigt. Die `id` ist bei dir eine andere:

   ```text
   _mta-sts.example.org.   TXT   "v=STSv1; id=20261228195909"
   ```

6. Warte ein bis zwei Wochen im Modus `testing`. Stelle dann auf `enforce` und auf eine Gültigkeit von mindestens einer Woche um.

- **Nach jeder Änderung an der Datei** bekommt der TXT-Eintrag eine neue `id`. Trage sie im DNS nach, sonst merken andere Server nichts davon. Die Seite und die DNS-Prüfung melden eine veraltete `id`.
- **Vor `enforce`** prüft die Oberfläche, ob dein Mailserver und alle MX-Einträge der Domain in der Datei stehen und ob das Zertifikat von maddy öffentlich gültig ist. Sonst käme keine Post von Servern mehr an, die MTA-STS beachten.
- **Berichte:** Im Modus `testing` erfährst du von Problemen nur, wenn auch der TLS-RPT-Eintrag gesetzt ist. Die Seite zeigt ihn als letzten Punkt.
- **Abschalten:** Speichere den Modus `none`, ändere die `id` im DNS und entferne alles erst, wenn die alte Gültigkeit abgelaufen ist.
- **Port 443 ist schon belegt:** siehe [Betrieb hinter nginx oder Caddy](#betrieb-hinter-nginx-oder-caddy).

Auf Port 443 gibt es nur diese eine Datei, nicht die Oberfläche. Ohne veröffentlichte Richtlinie bleibt der Port zu.

### Firewall

Die Seite verwaltet `ufw`. Beim Einschalten bleiben die Ports von SSH und der Oberfläche offen. Die letzte Regel, die einen dieser Ports offen hält, lässt sich nicht löschen.

### Backups

Ein Backup enthält Konfiguration, Zugänge, Aliase, DKIM-Schlüssel, die Daten der Oberfläche und auf Wunsch alle Mails. Es liegt in `/var/backups/maddy-xzitgui/`. Lade es zusätzlich herunter, denn bei einem Plattenschaden ist es sonst mit verloren.

- Automatische Backups starten nach 02:30 Uhr.
- Beim Wiederherstellen legt die Oberfläche den bisherigen Stand unter `/var/lib/maddy/before-restore-…` und `/etc/maddy/.before-restore-…` ab. Lösche diese Ordner, wenn alles funktioniert.
- Scheitert die Wiederherstellung, wird sie rückgängig gemacht.

Backups enthalten Passwort-Hashes und private Schlüssel.

### Admins, Rollen und zweiter Faktor

| | Admin | Superadmin |
|---|---|---|
| Postfächer, Aliase, Domains, Schalter, Statistik, DNS, MTA-STS, Warteschlange, Protokoll, maddy neu starten | ja | ja |
| Adminkonten, Firewall, Backups, Einstellungen, Änderungsprotokoll | nein | ja |

Jeder Admin kann eine Authenticator-App, Codes per E-Mail oder beides einrichten. Für Codes per E-Mail muss ein Superadmin vorher unter **Einstellungen, Anmeldecodes** den Versand einrichten, am einfachsten mit **Automatisch einrichten**. Nimm für die Codes eine Adresse, die nicht auf diesem Server liegt. Postfachbesitzer richten ihren zweiten Faktor im eigenen Bereich ein, dort nur mit Authenticator-App.

## Betrieb hinter nginx oder Caddy

Vorlagen: `deploy/nginx.conf.example` und `deploy/Caddyfile.example`. Stelle unter **Einstellungen, Zugang** ein:

- Nur auf dieser Adresse erreichbar: `127.0.0.1`
- Verschlüsselung: Aus, ein Proxy verschlüsselt
- Vertrauenswürdige Proxys: `127.0.0.1, ::1`

Der Proxy muss den `Host`-Header weitergeben, sonst lehnt die Oberfläche Änderungen ab.

**MTA-STS mit nginx oder Caddy:** Belegt der andere Webserver Port 443, dann wähle unter **MTA-STS, Auslieferung** den Punkt „Ein anderer Webserver auf diesem Server“. Die Seite zeigt den passenden Abschnitt für beide Programme mit deiner Domain. Das Zertifikat für `mta-sts.example.org` holt in diesem Fall der andere Webserver, Caddy macht das von allein. Für nginx mit certbot: `sudo certbot certonly --nginx -d mta-sts.example.org`. Die Datei bearbeitest du weiterhin in der Oberfläche.

## Aussehen anpassen und minimieren

Bootstrap liegt unverändert in `web/vendor/bootstrap/`. Alle Anpassungen stehen in `web/css/custom.css`, Farben als CSS-Variablen am Anfang der Datei. Symbole und Schriften liegen ebenfalls lokal.

- **Kleine Änderungen:** unter **Einstellungen, Oberfläche, Eigenes CSS**. Sie überstehen Updates und werden automatisch minimiert. Beispiel für eine andere Hauptfarbe: `:root { --x-key: #7a1f5c; --x-key-hover: #5e1747; }`
- **Dateien bearbeiten:** in `/opt/maddy-xzitgui/web/`. Schalte vorher **Minimierte Dateien ausliefern** aus, um Änderungen direkt zu sehen, und klicke am Schluss auf **Neu minimieren**. Ein Update überschreibt diese Dateien.
- **Weitere Dateien:** in `web/assets.json` eintragen. Die Reihenfolge dort ist die Ladereihenfolge.
- **Texte und Sprachen:** alle Texte stehen in `web/js/i18n.js`.

## Kommandozeile

```text
sudo maddy-xzitgui admin list
sudo maddy-xzitgui admin create NAME --role admin --email ADRESSE
sudo maddy-xzitgui admin passwd NAME        neues Passwort setzen
sudo maddy-xzitgui admin reset-2fa NAME     zweiten Faktor abschalten
sudo maddy-xzitgui admin enable NAME        gesperrtes Konto freigeben
sudo maddy-xzitgui admin delete NAME
sudo maddy-xzitgui integrate                Zeilen in maddy.conf einfügen
sudo maddy-xzitgui minify                   CSS und JavaScript neu minimieren
sudo maddy-xzitgui backup [--no-mail]
sudo maddy-xzitgui restore DATEI [--with-gui]
```

**Ausgesperrt?** `admin passwd` setzt das Passwort neu, `admin reset-2fa` entfernt den zweiten Faktor.

## Update und Deinstallation

**Update mit ZIP:** neue ZIP-Datei entpacken und `sudo bash install.sh` ausführen.

**Update mit git:** Liegt das Projekt in einem Git-Repository, das du auf dem Server geklont hast, genügt `sudo bash update.sh`. Das Skript holt den neuen Stand mit `git pull` und startet `install.sh`. Beides einzeln geht genauso. `build.sh` brauchst du dafür nicht, die fertigen Programme liegen in `bin/`.

Konten, Einstellungen und Statistik bleiben in beiden Fällen erhalten, und das Skript stellt keine Fragen zur Oberfläche. Am Ende nennt es die vorhandenen Adminkonten. Fehlen für neue Funktionen Zeilen in `maddy.conf`, fügt es sie ein und startet maddy kurz neu. Deinstalliere vorher nichts.

**Umstieg von `xzit-maddy-gui`:** So hieß die erste Fassung. `install.sh` erkennt sie, sichert ihre Daten nach `/var/backups/xzit-maddy-gui-DATUM.tar.gz` und hält sie an. Dann übernimmt es Adminkonten mit Passwort und zweitem Faktor, Einstellungen, Statistik, Backups, Aliase und Schalter und stellt `maddy.conf` um. Entfernt wird die alte Fassung erst, wenn die neue läuft. Postfach-Passwörter liegen bei maddy selbst und werden nicht angefasst. Gibt es ein Adminkonto in beiden Fassungen, gilt das zuletzt benutzte.

**Deinstallation:** `sudo /opt/maddy-xzitgui/bin/uninstall.sh`, mit `--purge` auch Konten und Einstellungen. maddy, Postfächer, Aliase und Backups bleiben. Die Zeilen in `maddy.conf` stören nicht: Aliase und Weiterleitungen wirken weiter, Filter nicht mehr, dann landet alles im Posteingang. Willst du sie entfernen, kopiere die passende Fassung aus `/etc/maddy/xzitgui/conf-history/` zurück und starte maddy neu.

## Wenn etwas nicht klappt

| Problem | Lösung |
|---|---|
| Seite nicht erreichbar | `systemctl status maddy-xzitgui`, danach Port in der Firewall des Serveranbieters freigeben |
| „Der Hilfsdienst läuft nicht“ | `systemctl restart maddy-xzitgui-helper`, Grund mit `journalctl -u maddy-xzitgui-helper` |
| „maddy hat die neue Konfiguration abgelehnt“ | Die Meldung nennt den Grund, oft ein fehlendes Zertifikat. Prüfe mit `sudo -u maddy maddy verify-config` |
| „maddy.conf weicht vom üblichen Aufbau ab“ | Unter **Einstellungen, Mailserver** stehen die Abschnitte zum Einfügen von Hand |
| „maddy läuft noch mit der alten Fassung“ | `maddy.conf` wurde nach dem Start geändert. Drücke in der Übersicht auf **Neu starten**. `systemctl reload maddy` genügt nicht: maddy bis 0.9.8 beachtet nur den ersten Reload nach einem Start |
| Nach dem Update erscheint weiter die alte Oberfläche | Ein anderes Programm belegt den Port, zum Beispiel eine zweite, umbenannte Installation. `sudo ss -ltnp 'sport = :8088'` nennt es, `sudo systemctl disable --now NAME` schaltet dessen Dienst ab. Danach `sudo systemctl restart maddy-xzitgui`. `install.sh` prüft das am Ende selbst |
| Eine Funktion aus diesem Handbuch fehlt | Links unten steht unter der Versionsnummer der **Stand** der Oberfläche, auf der Kommandozeile zeigt ihn `maddy-xzitgui version`. Ist er älter als dein ZIP, wurde das Update nicht eingespielt |
| Statistik bleibt leer | maddy muss nach stderr oder syslog protokollieren. Das ist der Standard. Prüfe eine Zeile `log` in `maddy.conf` |
| Mails kommen nicht hinaus | **Warteschlange** zeigt den Grund. Bei Zeitüberschreitungen sperrt der Anbieter meist Port 25 |
| Mailprogramme bekommen auf Port 465 keine Antwort, oder im Protokoll steht `DATA error … i/o timeout` | Siehe [Große Pakete kommen nicht an](#große-pakete-kommen-nicht-an) |
| MTA-STS: Das Zertifikat kommt nicht | Teste von einem anderen Rechner: `curl -vk --max-time 10 https://mta-sts.example.org`. Eine Zeitüberschreitung heißt, dass Port 443 gesperrt ist, meist in der Firewall des Serveranbieters. Bleibt nur die Verschlüsselung hängen, siehe [Große Pakete kommen nicht an](#große-pakete-kommen-nicht-an) |
| „Zu viele Fehlversuche“ | 15 Minuten warten oder `sudo systemctl restart maddy-xzitgui` |

### Große Pakete kommen nicht an

Manche Anbieter leiten den Verkehr durch einen DDoS-Schutz, der Pakete voller Größe still verwirft. Anmeldung und kurze Befehle klappen dann, aber Mails bleiben beim Empfang hängen, und neuere Programme bekommen auf Port 465 und 993 keine Antwort.

Teste von einem anderen Rechner aus:

```bash
curl -v --max-time 10 smtps://mail.example.org:465
curl -v --max-time 10 --curves X25519 smtps://mail.example.org:465
```

Den Empfang auf Port 25 prüfst du getrennt, am besten von dem Server aus, dessen Mails hängen bleiben. Der Befehl schickt ein kleines und ein großes Paket, aber keine Mail:

```bash
for n in 10 3000; do timeout 25 bash -c '
exec 3<>/dev/tcp/mail.example.org/25 && read -t 10 -u 3 x && printf "NOOP %0'$n'd\r\n" 0 >&3 && read -t 10 -u 3 x &&
echo "'$n' Zeichen: Antwort ${x:0:3}"' || echo "$n Zeichen: KEINE Antwort"; done
```

- **Nur der zweite curl-Befehl zeigt eine Zeile mit `220`, oder nur 10 Zeichen bekommen eine Antwort:** Große Pakete gehen verloren. Der folgende Block verkleinert sie dauerhaft. Führe ihn auf dem Mailserver aus und melde das Problem deinem Anbieter.
- **Beide curl-Befehle bleiben nach „Client hello“ hängen:** Die Firewall des Anbieters filtert den Port. Er darf dort nicht als „SSH“ oder ein anderer Dienst eingetragen sein.

```bash
DEV=$(ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
printf '[Unit]\nDescription=MTU 1400\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/ip link set dev %s mtu 1400\n\n[Install]\nWantedBy=multi-user.target\n' "$DEV" | sudo tee /etc/systemd/system/mtu-1400.service
sudo systemctl enable --now mtu-1400.service
```

Rückgängig machst du es mit `sudo systemctl disable mtu-1400.service` und einem Neustart des Servers.

## Aufbau und Sicherheit

```text
Browser ── HTTPS 8088 ──> maddy-xzitgui (Benutzer maddygui, keine Root-Rechte)
                              │ Unix-Socket, nur für maddygui
                              v
                          maddy-xzitgui-helper (root, feste Liste von Aktionen)
                              │
                              v
                          maddy, systemctl, ufw, sqlite3
```

- Passwörter der Admins: PBKDF2-SHA-256 mit 600.000 Runden. Postfach-Passwörter speichert maddy selbst mit bcrypt. App-Passwörter sind zufällig erzeugt (90 Bit) und liegen ebenfalls nur als bcrypt-Hash auf dem Server.
- Sitzungen: Cookie mit `HttpOnly`, `Secure` und `SameSite=Strict`, dazu CSRF-Schutz und eine strenge Content Security Policy
- Anmeldung: Sperre für 15 Minuten nach 5 Fehlversuchen pro Konto und IP-Adresse oder 20 pro IP-Adresse
- Wer die Weboberfläche vollständig übernimmt, kann die Mail verwalten und Backups auslesen, bekommt aber keine beliebigen Root-Befehle. Öffne den Port deshalb nur für die Adressen, die ihn brauchen, zum Beispiel mit einer Firewall-Regel „nur von dieser IP“.

| Pfad | Inhalt |
|---|---|
| `/opt/maddy-xzitgui/` | Programm und Webdateien |
| `/etc/maddy-xzitgui/web/config.json` | Einstellungen der Oberfläche |
| `/etc/maddy-xzitgui/helper.json` | Pfade für den Hilfsdienst, nur für root |
| `/var/lib/maddy-xzitgui/` | Adminkonten, zweite Faktoren der Postfächer, Statistik, Änderungsprotokoll, MTA-STS-Richtlinien und deren Zertifikate |
| `/etc/maddy/xzitgui/` | Aliase, Schalter, App-Passwörter, Filter, frühere Fassungen von `maddy.conf` |
| `/var/backups/maddy-xzitgui/` | Backups |

**Selbst bauen:** Mit Go ab 1.25 erzeugt `./build.sh` beide Programmdateien neu. Für die Installation brauchst du das nicht, sie liegen fertig in `bin/`. Weitere Pakete sind nicht nötig.

## Bekannte Grenzen

- Installation, Einbindung in `maddy.conf` und Start liefen auf einem echten Ubuntu-Server mit maddy 0.9.8. Die Anmeldung mit App-Passwörtern, die Filter und die Prüfung der Absenderadresse wurden mit dem Originalcode von maddy 0.9.8 geprüft. Die übrigen Funktionen wurden bisher nur in einem Prüfstand mit dem Konfigurationsparser, dem Datenbankschema und dem Protokollformat von maddy 0.9.8 getestet. Mache vor größeren Änderungen ein Backup.
- App-Passwörter setzen voraus, dass die Postfach-Passwörter in `auth.pass_table` liegen, wie es bei maddy üblich ist. Mit PAM oder LDAP gibt es sie nicht.
- Postfachbesitzer können sich nur anmelden, wenn maddy die Passwörter in SQLite und mit bcrypt speichert. Beides ist bei maddy üblich. **Zweiten Faktor für alle Admins vorschreiben** gilt für sie nicht.
- Eine Abwesenheitsnotiz gibt es nicht, weil maddy keine automatischen Antworten verschicken kann.
- Kurze Einträge ohne Domain in `/etc/maddy/aliases` (`verkauf: anna`) gelten nur für den Empfang. Eine Weiterleitung, die Anna selbst einrichtet, wirkt auf sie nicht. Lege den Alias dafür in der Oberfläche an.
- Neue und gelöschte Domains, neue DKIM-Schlüssel, die Einbindung in `maddy.conf` und „Erneut versuchen“ in der Warteschlange starten maddy neu. Offene Verbindungen brechen dabei ab, Mailprogramme verbinden sich von selbst wieder.
- Backups und Postfachgrößen funktionieren nur mit SQLite, nicht mit PostgreSQL.
- Domains mit Umlauten wandelt die Oberfläche nach der Eingabe in die Form `xn--…` um. Anmelden geht in der Oberfläche und in Mailprogrammen mit beiden Schreibweisen. Postfächer, die eine ältere Version in einer solchen Domain angelegt hat, findet maddy nicht. Vergib dafür ein neues Passwort, danach funktionieren sie. Bei der Installation (`--domain`) gibst du sie selbst so ein.
- Steht in einer von Hand gepflegten Aliasliste ein gesperrtes Postfach, wird nur dessen Kopie verworfen.
