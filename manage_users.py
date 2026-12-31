#!/usr/bin/env python3
"""
CLI tool to manage the IRC server SQLite user database.
Usage (inside container):
  python3 /manage_users.py list
  python3 /manage_users.py add <username> [--password PWD | --password-stdin] [--note TEXT]
  python3 /manage_users.py passwd <username> [--password PWD | --password-stdin]
  python3 /manage_users.py del <username>
  python3 /manage_users.py enable <username>
  python3 /manage_users.py disable <username>
  python3 /manage_users.py verify <username> [--password PWD | --password-stdin]
"""
import argparse
import getpass
import os
import sys

# Ensure sibling import works regardless of working directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import user_db


def read_password(args, confirm: bool = True) -> str:
    if getattr(args, 'password_stdin', False):
        pw = sys.stdin.readline().rstrip('\r\n')
        if not pw:
            print("[!] Puste hasło ze stdin.", file=sys.stderr)
            sys.exit(1)
        return pw
    if getattr(args, 'password', None) is not None:
        return args.password
    pw = getpass.getpass("Hasło: ")
    if not pw:
        print("[!] Hasło nie może być puste.", file=sys.stderr)
        sys.exit(1)
    if confirm:
        pw2 = getpass.getpass("Powtórz hasło: ")
        if pw != pw2:
            print("[!] Hasła się nie zgadzają.", file=sys.stderr)
            sys.exit(1)
    return pw


def cmd_list(args):
    users = user_db.list_users(db_path=args.db)
    if not users:
        print("(baza użytkowników jest pusta — dodaj konto poleceniem: add <login>)")
        return
    print(f"{'LOGIN':<20} {'STATUS':<10} {'UTWORZONO':<24} {'OSTATNIE LOGOWANIE':<24} NOTATKA")
    print("-" * 96)
    for u in users:
        status = "AKTYWNY" if u['active'] else "BLOKADA"
        last_login = u['last_login'] or "-"
        note = u['note'] or ""
        print(f"{u['username']:<20} {status:<10} {u['created_at']:<24} {last_login:<24} {note}")
    print(f"\nŁącznie kont: {len(users)}")


def cmd_add(args):
    pw = read_password(args, confirm=True)
    try:
        user_db.add_user(args.username, pw, note=args.note or '', db_path=args.db)
        print(f"[+] Dodano użytkownika '{args.username}'.")
    except ValueError as e:
        print(f"[!] Błąd: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_passwd(args):
    pw = read_password(args, confirm=True)
    try:
        ok = user_db.set_password(args.username, pw, db_path=args.db)
    except ValueError as e:
        print(f"[!] Błąd: {e}", file=sys.stderr)
        sys.exit(1)
    if not ok:
        print(f"[!] Nie znaleziono użytkownika '{args.username}'.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Zmieniono hasło dla użytkownika '{args.username}'.")


def cmd_del(args):
    if not user_db.delete_user(args.username, db_path=args.db):
        print(f"[!] Nie znaleziono użytkownika '{args.username}'.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Usunięto użytkownika '{args.username}'.")


def cmd_enable(args):
    if not user_db.set_active(args.username, True, db_path=args.db):
        print(f"[!] Nie znaleziono użytkownika '{args.username}'.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Odblokowano użytkownika '{args.username}'.")


def cmd_disable(args):
    if not user_db.set_active(args.username, False, db_path=args.db):
        print(f"[!] Nie znaleziono użytkownika '{args.username}'.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Zablokowano użytkownika '{args.username}'.")


def cmd_verify(args):
    pw = read_password(args, confirm=False)
    ok, canonical = user_db.verify_user(args.username, pw, db_path=args.db, update_last_login=False)
    if ok:
        print(f"[+] OK: poprawne dane logowania dla '{canonical}'.")
        sys.exit(0)
    print("[!] BŁĄD: nieprawidłowy login, hasło lub konto zablokowane.", file=sys.stderr)
    sys.exit(1)


def cmd_init(args):
    user_db.init_db(db_path=args.db)
    print(f"[+] Zainicjalizowano bazę użytkowników: {args.db}")


def cmd_count(args):
    print(user_db.count_users(db_path=args.db))


def main():
    parser = argparse.ArgumentParser(description="Zarządzanie bazą użytkowników serwera IRC")
    parser.add_argument('--db', default=user_db.DEFAULT_DB_PATH, help="Ścieżka do pliku SQLite (domyślnie USER_DB_PATH lub /data/users.db)")
    sub = parser.add_subparsers(dest='command', required=True)

    p_init = sub.add_parser('init', help='Inicjalizuj bazę danych')
    p_init.set_defaults(func=cmd_init)

    p_count = sub.add_parser('count', help='Wypisz liczbę użytkowników')
    p_count.set_defaults(func=cmd_count)

    p_list = sub.add_parser('list', help='Wyświetl listę użytkowników')
    p_list.set_defaults(func=cmd_list)

    p_add = sub.add_parser('add', help='Dodaj użytkownika')
    p_add.add_argument('username')
    p_add.add_argument('--password', default=None, help='Hasło w argumencie (ostrożnie: historia powłoki)')
    p_add.add_argument('--password-stdin', action='store_true', help='Odczytaj hasło ze stdin')
    p_add.add_argument('--note', default='', help='Opcjonalna notatka')
    p_add.set_defaults(func=cmd_add)

    p_passwd = sub.add_parser('passwd', help='Zmień hasło użytkownika')
    p_passwd.add_argument('username')
    p_passwd.add_argument('--password', default=None, help='Nowe hasło w argumencie')
    p_passwd.add_argument('--password-stdin', action='store_true', help='Odczytaj nowe hasło ze stdin')
    p_passwd.set_defaults(func=cmd_passwd)

    p_del = sub.add_parser('del', aliases=['delete', 'rm'], help='Usuń użytkownika')
    p_del.add_argument('username')
    p_del.set_defaults(func=cmd_del)

    p_en = sub.add_parser('enable', help='Odblokuj użytkownika')
    p_en.add_argument('username')
    p_en.set_defaults(func=cmd_enable)

    p_dis = sub.add_parser('disable', help='Zablokuj użytkownika')
    p_dis.add_argument('username')
    p_dis.set_defaults(func=cmd_disable)

    p_ver = sub.add_parser('verify', help='Sprawdź poprawność loginu i hasła')
    p_ver.add_argument('username')
    p_ver.add_argument('--password', default=None)
    p_ver.add_argument('--password-stdin', action='store_true')
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
