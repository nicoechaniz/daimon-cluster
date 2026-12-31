"""Use the holders of an opened key file: check them, or authorize one new body.

The public papers travel between the two computers in the `tramite` folder, beside
the opened file. Private keys of the new body stay on the new computer; the holders
of the file stay sealed on disk and are opened only in memory.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from . import holder_file

FAILED: Final = ("No se pudo. Puede ser que hayan pasado más de 24 horas o que se haya mezclado con un intento "
                 "anterior: empezá de nuevo desde el paso 1.")
DAMAGED: Final = "El cuerpo de {} está incompleto o dañado. No cambié nada: pedí ayuda antes de seguir."
CLIENT: Final = {"client.json", "capability.key"}
PACKAGE: Final = ({"runtime.json", "custody.json", "transport-custody.json", "client.json", "client.key"}, CLIENT, CLIENT)
HOST: Final = Path("/etc/holder-file/host.json")
OWN: Final = Path("/root/cuerpo-nuevo")
TTL: Final = "86400"
STEP: Final = {"tramite.json": "1 (pedir)", "authority.json": "1 (pedir)", "base-runtime.json": "1 (pedir)",
               "recovery.json": "1 (pedir)", "request.json": "2 (preparar)", "activation.json": "3 (firmar)"}
PASSWORD: Final = "Contraseña de la llave (esperá a que la pida; no se ve mientras escribís): "
AUTHORITY: Final = ("manifest", "control_artifacts", "control_head", "credentials", "incarnations")


class KitError(RuntimeError):
    """A reason told to the person."""


def answer(given: str | None, question: str, pattern: str, reason: str) -> str:
    while True:
        value = given if given is not None else input(question).strip()
        if re.fullmatch(pattern, value):
            return value
        if given is not None:
            raise KitError(reason)
        print(reason)


def code(request: Path, recovery: bool) -> str:
    """Twelve digits for one exact request and operation, to compare between the two computers."""
    kind = b"recuperacion\0" if recovery else b"alta\0"
    text = f"{int.from_bytes(hashlib.sha256(kind + request.read_bytes()).digest()[:8]) % 10**12:012d}"
    return "-".join(text[i:i + 4] for i in (0, 4, 8))


def addresses() -> list[str]:
    try:
        rows = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], check=True, capture_output=True).stdout)
    except (OSError, subprocess.CalledProcessError, ValueError):
        return []
    return [item["local"] for row in rows for item in row.get("addr_info", []) if not item["local"].startswith("127.")]


def aside(path: Path) -> Path | None:
    """Keep what is there under another name; nothing is deleted or replaced."""
    if not os.path.lexists(path):
        return None
    other = next(x for x in (path.with_name(f"{path.stem}-anterior-{n}{path.suffix}") for n in range(1, 1000))
                 if not os.path.lexists(x))
    path.rename(other)
    return other


def put(target: Path, data: bytes) -> Path | None:
    """Write one new file. What had that name is kept aside, unless it is already the same."""
    if target.is_file() and not target.is_symlink() and target.read_bytes() == data:
        return None
    kept = aside(target)
    with open(target, "xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return kept


def as_person(work: Callable[[], object]) -> None:
    """Run it as whoever wrote sudo: the papers are theirs, and nothing of others is reachable."""
    uid = int(os.environ.get("SUDO_UID", "0"))
    if os.geteuid() or not uid:
        work()
        return
    sys.stdout.flush()
    child = os.fork()
    if not child:
        code = 1
        try:
            os.setgroups([])
            os.setgid(int(os.environ["SUDO_GID"]))
            os.setuid(uid)
            work()
            sys.stdout.flush()
            code = 0
        except OSError as error:
            code = error.errno or 1
        finally:
            os._exit(code)
    if code := os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]):
        raise OSError(code, os.strerror(code))


class Kit:
    def __init__(self, opened: Path, work: Path, host: Path, own: Path, password_stdin: bool = False) -> None:
        self.opened, self.work, self.host, self.own = opened, work, host, own
        self.papers = opened.parent / "tramite"
        self.password_stdin = password_stdin
        self.count = 0

    def fresh(self, name: str) -> Path:
        self.count += 1
        directory = self.work / f"paso-{self.count}"
        directory.mkdir(mode=0o700)
        return directory / name

    def private(self, source: Path) -> Path:
        """Files that came from a phone have open modes: the commands get an owner-only copy in memory."""
        target = self.fresh(source.name)
        try:
            data = source.read_bytes()
        except OSError as error:
            raise KitError(f"Todavía falta el paso {STEP.get(source.name, source.name)}, o la carpeta tramite no se copió "
                           f"entera: no está {source.name}.") from error
        target.write_bytes(data)
        return target

    def paper(self, name: str) -> Path:
        return self.private(self.papers / name)

    def document(self, name: str, value: Any) -> Path:
        from daimon_matrix.canonical import canonical_bytes
        target = self.fresh(name)
        target.write_bytes(canonical_bytes(value))
        return target

    def publish(self, *files: Path) -> None:
        """Leave these public files in the papers, written by the person who carries them."""
        rows = [(self.papers / file.name, file.read_bytes()) for file in files]

        def work() -> None:
            for target, data in rows:
                if kept := put(target, data):
                    print(f"Ya había otro {target.name}: lo dejé como {kept.name}.")
        as_person(work)

    def new_papers(self) -> None:
        def work() -> None:
            if kept := aside(self.papers):
                print(f"Ya había una carpeta tramite: la dejé como {kept.name}. La que hay que llevar es la nueva.")
            self.papers.mkdir()
        as_person(work)

    def step(self, command: str, *arguments: Any, password: bytes | None = None) -> None:
        """One published daimon-rebirth command."""
        from daimon_matrix import operator_rebirth
        row = [command, *map(str, arguments)]
        read = None
        if password is not None:
            read, end = os.pipe()
            with os.fdopen(end, "wb") as stream:
                stream.write(password)
            row += ["--password-fd", str(read)]
        saved = sys.stdout, sys.stderr
        try:
            with open(os.devnull, "w") as quiet:
                sys.stdout = sys.stderr = quiet
                code = operator_rebirth.main(row)
        except SystemExit as error:
            code = error.code
        except operator_rebirth.RebirthError as error:
            raise KitError(f"{FAILED} ({error})") from error
        finally:
            sys.stdout, sys.stderr = saved
            if read is not None:
                try:
                    os.close(read)
                except OSError:
                    pass
        if code:
            raise KitError(FAILED)

    def own_holders(self) -> tuple[dict[str, Path], bytes]:
        password = (sys.stdin.buffer.readline().rstrip(b"\n") if self.password_stdin
                    else unicodedata.normalize("NFC", getpass.getpass(PASSWORD)).encode())
        found = {}
        for role in holder_file.ROLES:
            directory = self.fresh(role)
            directory.mkdir(mode=0o700)
            for name in holder_file.FILES:
                (directory / name).write_bytes((self.opened / "llaves" / role / name).read_bytes())
            try:
                if holder_file.check_sealed(directory, password)[0] != role:
                    raise KitError("Las llaves del archivo están mezcladas.")
            except holder_file.HolderFileError as error:
                raise KitError("Las llaves no abren: la contraseña no es esa (fijate en mayúsculas y tildes) "
                               "o el archivo está dañado.") from error
            found[role] = directory
        return found, password

    def settings(self) -> dict[str, Any]:
        try:
            return json.loads(self.host.read_bytes())
        except (OSError, ValueError) as error:
            raise KitError("Esta computadora no tiene la otra llave: este paso va en la que ya tiene un cuerpo "
                           "que funciona y su propia llave.") from error

    def host_holders(self, settings: dict[str, Any]) -> tuple[dict[str, Path], bytes]:
        base = Path(settings["holders"])
        password = Path(settings["password"]).read_bytes().strip()
        return {role: base / role for role in holder_file.ROLES}, password

    # -- the steps ---------------------------------------------------------------

    def probar(self, _arguments: argparse.Namespace) -> None:
        self.own_holders()
        print("Las dos llaves abren con esa contraseña.\n"
              "(Esto no dice si siguen vigentes: si después se cambiaron las llaves raíz, la RAÍZ de acá ya no sirve.)")

    def pedir(self, arguments: argparse.Namespace) -> None:
        """On the computer with a living body: put its public state in the papers."""
        from daimon_matrix.operator_rebirth import AUTHORITY_SCHEMA
        settings = self.settings()
        runtime = json.loads(Path(settings["runtime"]).read_bytes())
        origin = runtime["local_origin"]
        active = {row["embodiment_id"] for row in runtime["manifest"]["embodiments"] if row["status"] == "active"}
        if origin["embodiment_id"] not in active:
            raise KitError("El cuerpo de esta computadora está dado de baja: su estado no sirve para esto.")
        authority = self.document("authority.json", {"schema": AUTHORITY_SCHEMA, **{k: runtime[k] for k in AUTHORITY}})
        base = self.document("base-runtime.json", runtime)
        mode: dict[str, Any] = {"recuperacion": bool(arguments.recuperar), "de": origin["body_ref"],
                                "targets": self.targets(runtime, settings, active)}
        mine = next(row for row in mode["targets"] if row["embodiment_id"] == origin["embodiment_id"])
        mode["direccion"] = urlsplit(mine["endpoint"]).hostname
        files = [authority, base]
        if arguments.recuperar:
            word = "REEMPLAZAR"
            print("Esto cambia las llaves raíz y da de baja a TODOS los cuerpos de hoy, también al de esta computadora.")
            if not arguments.si and input(f"Para seguir escribí {word}: ").strip() != word:
                raise KitError("Cancelado.")
            files.append(self.replace_root(authority, settings))
            print("Las tres llaves raíz nuevas quedaron en", Path(settings["holders"]).parent / "raiz-nueva")
        self.new_papers()
        self.publish(*files, self.document("tramite.json", mode))
        print("Paso 1 listo. Llevá la carpeta tramite a la computadora nueva, como dice la hoja, y hacé el paso 2 (preparar).")

    @staticmethod
    def targets(runtime: dict[str, Any], settings: dict[str, Any], active: set[str]) -> list[dict[str, Any]]:
        peer = runtime["peer_transport"]
        rows = {row["embodiment_id"]: row for row in peer["targets"] if row["embodiment_id"] in active}
        me = runtime["local_origin"]["embodiment_id"]
        rows[me] = {"embodiment_id": me, "timeout_ms": 5000, "endpoint": settings.get("endpoint")
                    or f"http://{peer['listen_host']}:{peer['listen_port']}/dm-peer/v1"}
        return [rows[key] for key in sorted(rows)]

    def replace_root(self, authority: Path, settings: dict[str, Any]) -> Path:
        """Two recovery holders replace the root with three new root holders, kept on this host."""
        theirs, password = self.own_holders()
        ours, host_password = self.host_holders(settings)
        base = Path(settings["holders"]).parent / "raiz-nueva"
        if base.exists():
            raise KitError(f"Ya hay un reemplazo empezado en {base}. No lo piso: pedí ayuda antes de seguir.")
        base.mkdir(mode=0o700)
        new = [base / str(number) for number in range(1, 4)]
        for directory in new:
            self.step("create-replacement-root-holder", "--authority", authority, "--output", directory,
                      password=host_password)
        intent, recovery = self.fresh("intent.json"), self.fresh("recovery.json")
        descriptors = [x for d in new for x in ("--holder-descriptor", d / "descriptor.json")]
        self.step("create-recovery-intent", "--authority", authority, *descriptors, "--threshold", 2,
                  "--output", intent, "--ttl-seconds", TTL)
        shares: list[Any] = []
        for holder, secret in [(theirs["recovery"], password), (ours["recovery"], host_password),
                               *((d, host_password) for d in new)]:
            share = self.fresh("share.json")
            self.step("recovery-share", "--authority", authority, "--intent", intent, "--holder", holder,
                      "--output", share, password=secret)
            shares += ["--share", share]
        self.step("aggregate-recovery", "--authority", authority, "--intent", intent, *shares, "--output", recovery)
        return recovery

    def preparar(self, arguments: argparse.Namespace) -> None:
        """On the new computer: make the new body's own keys and its request."""
        if self.host.exists():
            raise KitError("Esta es la primera computadora, la que ya tiene un cuerpo. El paso 2 va en la nueva.")
        mode = json.loads(self.paper("tramite.json").read_bytes())
        if self.own.exists():
            print(f"En {self.own} ya hay un cuerpo de otro intento. No borro nada: lo puedo apartar con otro nombre.")
            if not arguments.apartar and input("Para apartarlo y empezar este escribí APARTAR: ").strip() != "APARTAR":
                raise KitError("No cambié nada.")
            print("Quedó en", aside(self.own))
        label = answer(arguments.nombre, "Nombre corto para esta computadora, por ejemplo taller: ",
                       r"[a-z][a-z0-9-]{0,30}", "Ese nombre no sirve: solo letras minúsculas sin tilde y números, sin espacios.")
        if not arguments.direccion:
            print("La primera computadora usa la dirección", mode["direccion"])
            print("Direcciones de esta computadora:", ", ".join(addresses()) or "no encontré ninguna")
        address = answer(arguments.direccion, "Escribí la que esté en la misma red que la primera: ",
                         r"[A-Za-z0-9][A-Za-z0-9.-]{2,119}", "Esa dirección no sirve: tiene que ser como 192.0.2.5")
        being = mode["de"].rsplit(":", 1)[-1]
        profile = {"schema": "dm.operator.rebirth-target-profile/v1", "label": label,
                   "body_ref": f"cluster:{label}:{being}", "principal_id": f"{being}@{label}",
                   "listen_host": address, "listen_port": arguments.puerto,
                   "advertised_endpoint": f"http://{address}:{arguments.puerto}/dm-peer/v1",
                   "targets": [] if mode["recuperacion"] else mode["targets"]}
        self.own.mkdir(mode=0o700)
        password = os.urandom(32).hex().encode()
        secret = self.own / "clave"
        secret.write_bytes(password)
        try:
            row = ["--authority", self.paper("authority.json"), "--profile", self.document("profile.json", profile),
                   "--output", self.own / "preparacion", "--ttl-seconds", TTL]
            if mode["recuperacion"]:
                self.step("prepare-recovery", "--recovery", self.paper("recovery.json"), *row, password=password)
            else:
                self.step("prepare", *row, password=password)
        except KitError:
            if not (self.own / "preparacion").exists():
                secret.unlink()
                self.own.rmdir()
            raise
        # Signed for an earlier preparation.
        as_person(lambda: [aside(self.papers / old) for old in ("activation.json", "rollout.json")])
        self.publish(self.own / "preparacion/request.json")
        print("Anotá este código: te lo va a pedir el paso 3.\n\n    ",
              code(self.own / "preparacion/request.json", mode["recuperacion"]), "\n")
        print("Paso 2 listo. Llevá la carpeta tramite a la primera computadora y hacé el paso 3 (firmar).")

    def firmar(self, arguments: argparse.Namespace) -> None:
        """Back on the first computer: this file and that host sign together."""
        settings = self.settings()
        mode = json.loads(self.paper("tramite.json").read_bytes())
        authority, request = self.paper("authority.json"), self.paper("request.json")
        name = json.loads(request.read_bytes())["body"]["origin"]["body_ref"].split(":")
        if mode["recuperacion"]:
            print(f"RECUPERACIÓN de {name[-1]}: queda un solo cuerpo, el nuevo, en la computadora «{name[1]}».\n"
                  "TODOS los demás quedan de baja, también el de esta computadora.")
        else:
            print(f"ALTA de un cuerpo nuevo de {name[-1]} en la computadora «{name[1]}». Los demás siguen igual.")
        typed = arguments.codigo or input("Para firmar, escribí el código que mostró el paso 2: ")
        if re.sub(r"\D", "", typed) != code(request, mode["recuperacion"]).replace("-", ""):
            raise KitError("Ese código no es el de este trámite. No firmé nada. Fijate si lo copiaste bien; si está bien, "
                           "la carpeta tramite trae otro pedido: empezá de nuevo desde el paso 1.")
        ours, host_password = self.host_holders(settings)
        intent, activation = self.fresh("intent.json"), self.fresh("activation.json")
        if mode["recuperacion"]:
            new = Path(settings["holders"]).parent / "raiz-nueva"
            common = ["--authority", authority, "--recovery", self.paper("recovery.json"), "--request", request]
            names = ("create-recovery-authorization-intent", "recovery-authorization-share",
                     "aggregate-recovery-authorization")
            signers = [(new / "1", host_password), (new / "2", host_password)]
        else:
            common = ["--authority", authority, "--request", request]
            names = ("create-enrollment-intent", "enrollment-share", "aggregate-enrollment")
            theirs, password = self.own_holders()
            signers = [(theirs["root"], password), (ours["root"], host_password)]
        self.step(names[0], *common, "--output", intent, "--ttl-seconds", TTL)
        shares: list[Any] = []
        for holder, secret in signers:
            share = self.fresh("share.json")
            self.step(names[1], *common, "--intent", intent, "--holder", holder, "--output", share, password=secret)
            shares += ["--share", share]
        self.step(names[2], *common, "--intent", intent, *shares, "--output", activation)
        self.publish(activation)
        print("Paso 3 listo. Llevá la carpeta tramite a la computadora nueva y hacé el paso 4 (activar).")

    def activar(self, _arguments: argparse.Namespace) -> None:
        """On the new computer: turn the signature into the body's package."""
        from daimon_matrix.operator_rebirth import ACTIVATION_SCHEMA, RECOVERY_ACTIVATION_SCHEMA
        mode = json.loads(self.paper("tramite.json").read_bytes())
        signed = json.loads(self.paper("activation.json").read_bytes())["schema"]
        if signed != (RECOVERY_ACTIVATION_SCHEMA if mode["recuperacion"] else ACTIVATION_SCHEMA):
            raise KitError("La carpeta tramite mezcla papeles de un alta y de una recuperación. No cambié nada: empezá "
                           "de nuevo desde el paso 1.")
        package = self.own / "paquete"
        if os.path.lexists(package):
            print("El cuerpo nuevo ya estaba hecho. No lo toco: compruebo que esté entero y que sea de este trámite.")
        else:
            try:
                password = (self.own / "clave").read_bytes()
            except OSError as error:
                raise KitError("En esta computadora no se hizo el paso 2 (preparar).") from error
            self.step("activate-recovery" if mode["recuperacion"] else "activate",
                      "--base-runtime", self.paper("base-runtime.json"), "--preparation-dir", self.own / "preparacion",
                      "--request", self.paper("request.json"), "--activation", self.paper("activation.json"),
                      "--output", package, password=password)
        rollout = self.checked(package, mode["recuperacion"])
        if rollout is not None:
            self.publish(self.document("rollout.json", rollout))
        print(f"Paso 4 listo. El cuerpo nuevo quedó en {self.own}. Falta encenderlo: seguí la hoja.")
        if mode["recuperacion"]:
            print("También falta repartir las llaves raíz nuevas y hacer otro archivo de llaves: está en la hoja.")

    def checked(self, package: Path, recovery: bool) -> dict[str, Any] | None:
        """The package is what the installers accept and came from these papers. Its rollout, for an enrollment."""
        from .distributed_rebirth import create_rollout_bundle
        from .rebirth import _directory_manifest, _read_json, _sha, package_sources
        papers = {name: json.loads(self.paper(name).read_bytes()) for name in ("request.json", "activation.json")}
        try:
            mine = {name: _read_json(package / name) for name in papers}
            receipt, profile = _read_json(package / "receipt.json"), _read_json(package / "target-profile.json")
            sources = [set(_directory_manifest(path)) for path in package_sources(package)]
            whole = (all(needed <= found for needed, found in zip(PACKAGE, sources, strict=True))
                     and profile["schema"] == "dm.operator.rebirth-target-profile/v1"
                     and receipt["request_id"] == mine["request.json"]["request_id"]
                     and receipt["activation_id"] == mine["activation.json"]["activation_id"]
                     and receipt["runtime_sha256"] == _sha(_read_json(package / "runtime/runtime.json")))
            rollout = create_rollout_bundle(package) if whole and not recovery and mine == papers else None
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            raise KitError(DAMAGED.format(package)) from error
        if not whole:
            raise KitError(DAMAGED.format(package))
        if mine != papers:
            raise KitError(f"En {package} hay un cuerpo de otro trámite. No cambié nada: fijate si trajiste la carpeta "
                           "tramite correcta. Si querés hacer otro cuerpo, empezá de nuevo desde el paso 1.")
        return rollout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="llave.sh", description="Llaves de un daimon: ver LEEME.txt")
    parser.add_argument("--opened", type=Path, required=True, help=argparse.SUPPRESS)
    parser.add_argument("--work", type=Path, required=True, help=argparse.SUPPRESS)
    parser.add_argument("--host", type=Path, default=HOST, help=argparse.SUPPRESS)
    parser.add_argument("--own", type=Path, default=OWN, help=argparse.SUPPRESS)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("probar", parents=[common], help="comprobar que las llaves abren")
    ask = commands.add_parser("pedir", parents=[common], help="paso 1, en la computadora que tiene un cuerpo")
    ask.add_argument("--recuperar", action="store_true", help="además cambia las llaves raíz: ver la hoja")
    ask.add_argument("--si", action="store_true", help=argparse.SUPPRESS)
    new = commands.add_parser("preparar", parents=[common], help="paso 2, en la computadora nueva")
    new.add_argument("--nombre")
    new.add_argument("--direccion")
    new.add_argument("--apartar", action="store_true", help=argparse.SUPPRESS)
    new.add_argument("--puerto", type=int, default=22686)
    sign = commands.add_parser("firmar", parents=[common], help="paso 3, en la primera computadora")
    sign.add_argument("--codigo", help=argparse.SUPPRESS)
    commands.add_parser("activar", parents=[common], help="paso 4, en la computadora nueva")
    arguments = parser.parse_args(argv)
    os.umask(0o077)
    kit = Kit(arguments.opened, arguments.work, arguments.host, arguments.own, arguments.password_stdin)
    if arguments.command != "probar" and os.geteuid():
        print("Este paso necesita permisos de administrador: escribí la línea con sudo adelante.", file=sys.stderr)
        return 2
    try:
        getattr(kit, arguments.command)(arguments)
        return 0
    except KitError as error:
        print(error, file=sys.stderr)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.", file=sys.stderr)
    except OSError as error:
        print(f"No se pudo leer o escribir ({error.strerror}).", file=sys.stderr)
    except (KeyError, TypeError, ValueError):
        print("Un archivo de la carpeta tramite no se entiende: empezá de nuevo desde el paso 1.", file=sys.stderr)
    return 1
