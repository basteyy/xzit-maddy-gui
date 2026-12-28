# Third-party components

| Component | Version | License | Files |
|---|---|---|---|
| [Bootstrap](https://getbootstrap.com) | 5.3.9 | MIT | `web/vendor/bootstrap/` (unmodified except for the removed source map comment) |
| [Bootstrap Icons](https://icons.getbootstrap.com) | 1.13.2 | MIT | selected symbols in `web/img/icons.svg` |
| [Atkinson Hyperlegible Next and Mono](https://github.com/googlefonts/atkinson-hyperlegible-next) | 5.3.1 (Fontsource) | SIL OFL 1.1 | `web/fonts/` |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto), bcrypt and blowfish | 0.19.0 | BSD-3-Clause | `internal/bcrypt/`, license in `internal/bcrypt/LICENSE` (only the import path was changed) |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto/acme), acme | 0.62.0 | BSD-3-Clause | `internal/acme/`, unmodified, license in `internal/acme/LICENSE` |
| maddy.conf of [maddy](https://maddy.email) | 0.9.8 | GPLv3 | `internal/maddyconf/testdata/`, only for tests |

Everything else in the program only uses the Go standard library.
