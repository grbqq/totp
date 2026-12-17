"""totp komut satırı."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .otp import (
    generate_secret,
    hotp,
    seconds_remaining,
    totp,
    verify,
)


def _parse_time(value: str | None) -> float | None:
    if value is None:
        return None
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        from datetime import datetime

        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        raise argparse.ArgumentTypeError(f"geçersiz zaman: {value!r} (epoch veya ISO 8601)") from None


def cmd_secret(args: argparse.Namespace) -> int:
    print(generate_secret(args.bytes))
    return 0


def cmd_code(args: argparse.Namespace) -> int:
    if args.counter is not None:
        code = hotp(args.secret, args.counter, digits=args.digits, algorithm=args.algo)
    else:
        code = totp(args.secret, at=args.at, step=args.step, digits=args.digits, algorithm=args.algo)
    print(code)
    if args.show_remaining and args.counter is None:
        print(f"{seconds_remaining(args.step, args.at)} sn kaldı", file=sys.stderr)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ok = verify(
        args.secret,
        args.code,
        at=args.at,
        step=args.step,
        digits=args.digits,
        algorithm=args.algo,
        window=args.window,
    )
    print("geçerli" if ok else "geçersiz")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="totp",
        description="TOTP/HOTP üreteci ve doğrulayıcı — sıfırdan, bağımlılıksız.",
    )
    parser.add_argument("--version", action="version", version=f"totp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_secret = sub.add_parser("secret", help="rastgele base32 gizli anahtar üret")
    p_secret.add_argument("--bytes", type=int, default=20, help="bayt sayısı (10-64)")
    p_secret.set_defaults(func=cmd_secret)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("secret", help="base32 gizli anahtar")
        p.add_argument("--digits", type=int, default=6, choices=[6, 7, 8])
        p.add_argument("--algo", default="SHA1", choices=["SHA1", "SHA256", "SHA512"])
        p.add_argument("--step", type=int, default=30, help="TOTP adım süresi (sn)")
        p.add_argument("--at", type=_parse_time, default=None, help="zaman: epoch veya ISO 8601")

    p_code = sub.add_parser("code", help="anlık TOTP kodu (veya --counter ile HOTP)")
    add_common(p_code)
    p_code.add_argument("--counter", type=int, default=None, help="HOTP sayaç değeri")
    p_code.add_argument("--show-remaining", action="store_true", help="kalan saniyeyi yaz")
    p_code.set_defaults(func=cmd_code)

    p_verify = sub.add_parser("verify", help="kodu doğrula")
    add_common(p_verify)
    p_verify.add_argument("code", help="doğrulanacak kod")
    p_verify.add_argument("--window", type=int, default=1, help="±adım toleransı")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"totp: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
