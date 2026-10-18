"""
Narzędzie administracyjne serwera (uruchamiane na serwerze jako `sudo keystead-admin ...`):

    serve                             – uruchom serwer
    setup-token                       – jednorazowy token do założenia konta administratora w panelu WEB
    reset-admin                       – usuń konta administratorów (utrata telefonu z 2FA)
    add-user <login> [--name "..."]   – utwórz użytkownika i wypisz kod aktywacyjny
    enroll-code <login>               – nowy kod aktywacyjny dla urządzenia użytkownika
    list-users                        – lista użytkowników
    add-device <nazwa> [--user login] – token urządzenia bez kodu aktywacyjnego (tryb awaryjny)
    list-devices                      – lista urządzeń
    revoke-device <device_id>         – odetnij urządzenie
    status [--user login]             – stan sejfu
    backup                            – kopia zapasowa katalogu danych (do <dane>/backups)
    restore-backup <plik.tar.gz>      – przywrócenie serwera z kopii (przy zatrzymanej usłudze)
"""

import argparse
import json
import logging
import os
import sys

from server import SERVER_VERSION
from server.accounts import AdminStore, AuditLog, EnrollmentStore, UserStore
from server.config import ServerConfig
from server.devices import DeviceRegistry
from server.i18n import _, use_language
from server.storage import VaultStore


def _company_language(data_dir: str):
    """Język firmy z ustawień panelu (data_dir/settings.json) – komunikaty terminala w tym języku."""
    try:
        with open(os.path.join(data_dir, "settings.json"), "r", encoding="utf-8") as f:
            return (json.load(f).get("general") or {}).get("language")
    except (OSError, ValueError, AttributeError):
        return None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keystead-admin", description=_("KeyStead Server – serwer synchronizacji"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help=_("uruchom serwer HTTP"))
    sub.add_parser("setup-token", help=_("token do pierwszej konfiguracji panelu WEB"))
    sub.add_parser("reset-admin", help=_("usuń konta administratorów panelu"))
    au = sub.add_parser("add-user", help=_("utwórz użytkownika"))
    au.add_argument("username")
    au.add_argument("--name", default="")
    ec = sub.add_parser("enroll-code", help=_("nowy kod aktywacyjny"))
    ec.add_argument("username")
    sub.add_parser("list-users", help=_("lista użytkowników"))
    add = sub.add_parser("add-device", help=_("utwórz token dla urządzenia (bez kodu aktywacyjnego)"))
    add.add_argument("name", help=_('nazwa urządzenia, np. "PC praca"'))
    add.add_argument("--user", default="owner", help=_("login użytkownika"))
    sub.add_parser("list-devices", help=_("lista urządzeń"))
    rev = sub.add_parser("revoke-device", help=_("odwołaj token urządzenia"))
    rev.add_argument("device_id")
    st = sub.add_parser("status", help=_("stan sejfu"))
    st.add_argument("--user", default="owner")
    sub.add_parser("backup", help=_("utwórz kopię zapasową katalogu danych"))
    rb = sub.add_parser("restore-backup", help=_("przywróć serwer z kopii (usługa musi być zatrzymana)"))
    rb.add_argument("archive")
    return parser


def main(argv=None) -> int:
    config = ServerConfig.from_env()
    # Komunikaty terminala w języku firmy (Ustawienia → Ogólne w panelu); serwer HTTP ustala język dla każdego zapytania
    with use_language(_company_language(config.data_dir)):
        args = _parser().parse_args(argv)
        if args.cmd != "serve":
            return _command(args, config)
    return _serve(config)


def _serve(config: ServerConfig) -> int:
    import uvicorn
    from server.app import create_app
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ssl_kwargs = {}
    if config.tls_cert and config.tls_key:
        ssl_kwargs = {"ssl_certfile": config.tls_cert, "ssl_keyfile": config.tls_key}
    uvicorn.run(
        create_app(config), host=config.host, port=config.port, server_header=False,
        proxy_headers=True, forwarded_allow_ips=",".join(config.trusted_proxies), **ssl_kwargs
    )
    return 0


def _command(args, config: ServerConfig) -> int:
    users = UserStore(config.data_dir)
    devices = DeviceRegistry(config.data_dir)
    audit = AuditLog(config.data_dir)

    if args.cmd == "setup-token":
        admins = AdminStore(config.data_dir)
        if admins.has_admin():
            print(_("Konto administratora już istnieje. Aby je zresetować: keystead-admin reset-admin"))
            return 1
        token = admins.new_setup_token()
        print(_("Token konfiguracyjny panelu administratora (jednorazowy):") + "\n")
        print(f"    {token}\n")
        print(_("Otwórz panel: <adres serwera>/admin i wpisz token, aby utworzyć konto administratora."))
        return 0

    if args.cmd == "reset-admin":
        AdminStore(config.data_dir).reset_all()
        audit.add("admin_reset", actor="terminal")
        print(_("Usunięto konta administratorów. Wygeneruj token: keystead-admin setup-token"))
        return 0

    if args.cmd == "add-user":
        try:
            user = users.create(args.username, args.name, created_by="terminal")
        except ValueError as e:
            print(_("Błąd: {error}", error=e))
            return 1
        code, rec = EnrollmentStore(config.data_dir).create(user["user_id"], config.enrollment_ttl_hours, "terminal")
        audit.add("user_created", actor="terminal", user=user["user_id"])
        print(_("Utworzono użytkownika '{username}'.", username=user["username"]))
        print("\n" + _("Kod aktywacyjny (jednorazowy, ważny do {expires}):", expires=rec["expires_at"]) + f"\n\n    {code}\n")
        return 0

    if args.cmd == "enroll-code":
        if not users.get(args.username.lower()):
            print(_("Nie ma takiego użytkownika."))
            return 1
        code, rec = EnrollmentStore(config.data_dir).create(args.username.lower(), config.enrollment_ttl_hours, "terminal")
        audit.add("enrollment_code_created", actor="terminal", user=args.username.lower(), hint=rec["hint"])
        print(_("Kod aktywacyjny (jednorazowy, ważny do {expires}):", expires=rec["expires_at"]) + f"\n\n    {code}\n")
        return 0

    if args.cmd == "list-users":
        for u in users.list():
            state = _("ZABLOKOWANY") if u.get("disabled") else _("aktywny")
            n = len([d for d in devices.list_for_user(u["user_id"]) if not d.get("revoked")])
            print(f"{u['username']:<24} {state:<11} " + _("urządzeń: {n:<3}", n=n) + f" {u['display_name']}")
        return 0

    if args.cmd == "add-device":
        users.ensure(args.user, "Właściciel" if args.user == "owner" else args.user)  # i18n: data
        if not users.get(args.user):
            print(_("Nieprawidłowy login użytkownika."))
            return 1
        token, rec = devices.create(args.name, args.user)
        audit.add("device_created", actor="terminal", user=args.user, device=rec["name"])
        print(_("Utworzono urządzenie '{name}' (id: {device_id}) dla użytkownika '{user}'.",
                name=rec["name"], device_id=rec["device_id"], user=args.user))
        print("\n" + _("TOKEN (pokazywany tylko raz – wklej go w aplikacji, zakładka 'Serwer'):") + "\n")
        print(f"    {token}\n")
        return 0

    if args.cmd == "list-devices":
        rows = devices.list()
        if not rows:
            print(_("Brak urządzeń."))
        for d in rows:
            state = _("ODWOŁANY") if d.get("revoked") else _("aktywny")
            print(f"{d['device_id']}  {d.get('user_id', '-'):<16} {d['name']:<24} {state:<9} "
                  + _("ostatnio: {when}", when=d.get("last_seen") or "-"))
        return 0

    if args.cmd == "revoke-device":
        ok = devices.revoke(args.device_id)
        if ok:
            audit.add("device_revoked", actor="terminal", device_id=args.device_id)
        print(_("Token odwołany.") if ok else _("Nie znaleziono aktywnego urządzenia o tym id."))
        return 0 if ok else 1

    if args.cmd == "backup":
        from server.ops import BackupService
        info = BackupService(config.data_dir).create()
        audit.add("backup_created", actor="terminal", name=info["name"])
        print(_("Utworzono kopię: {path} ({size} B)", path=os.path.join(config.data_dir, "backups", info["name"]), size=info["size"]))
        return 0

    if args.cmd == "restore-backup":
        from server.ops import BackupService
        if not os.path.isfile(args.archive):
            print(_("Nie znaleziono pliku kopii."))
            return 1
        try:
            previous = BackupService.restore(args.archive, config.data_dir)
        except (OSError, ValueError) as e:
            print(_("Przywracanie nie powiodło się: {error}", error=e))
            return 1
        print(_("Przywrócono dane z {archive}.\nPoprzednie dane: {previous}\nUruchom usługę: sudo systemctl start keystead",
                archive=args.archive, previous=previous))
        return 0

    if args.cmd == "status":
        store = VaultStore(config.data_dir, config.max_history)
        meta = store.get_meta(args.user)
        print(_("Serwer {version}, id instancji: {server_id}, dane: {data_dir}",
                version=SERVER_VERSION, server_id=store.server_id, data_dir=config.data_dir))
        if not meta:
            print(_("Użytkownik '{user}' nie wysłał jeszcze sejfu.", user=args.user))
        else:
            print(_("Wersja {version}, {size} B, zmieniono {updated_at} przez {updated_by}", version=meta["version"],
                    size=meta["size"], updated_at=meta["updated_at"], updated_by=meta["updated_by"]))
            print(_("Przechowywane wersje: {n}", n=len(store.history(args.user))))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
