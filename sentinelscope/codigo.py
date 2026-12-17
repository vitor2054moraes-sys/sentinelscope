"""Análise de código numa pasta local: Gitleaks (segredos), Trivy (dependências vulneráveis, configuração e segredos) e
Semgrep (padrões inseguros no código, SAST).

Pedido do adm de 15/12/2026 ("utilize como ferramenta do app"). Gitleaks e Trivy já estavam instalados e fixados no
computador (pasta de ferramentas de segurança). O Semgrep entrou com o ok do adm de 16/12/2026 ("Instalo o Semgrep (pelo
pip, versão fixa) … sim"): a versão 1.182.1 já estava no ambiente do pip usado pela varredura do Rêmora, e os pacotes de
regras foram baixados UMA vez para a pasta de ferramentas (fora do git: a licença das regras não deixa redistribuir).
Nada é baixado ao rodar.

Defesas (docs/05_seguranca_ameacas_testes.md, A22 a A26; revisão de segurança de 16/12/2026):
- **Binário fixo:** caminho conhecido e sha256 fixado aqui, por sistema. Outro arquivo no lugar = não roda.
- **Só pasta do escopo:** cada alvo passa por `Escopo.verificar_pasta` (pasta local, sem rede, exclusão vence).
- **Sem rede:** o Trivy roda com a base local (sem atualizar), sem telemetria e sem consultas; o ambiente leva um
  proxy morto em 127.0.0.1, para qualquer tentativa de HTTP falhar. O Gitleaks não usa rede.
- **Processo contido:** argumentos em lista (nunca shell), ambiente mínimo (as variáveis do usuário, com chaves, não
  passam), pasta de trabalho temporária própria, tempo-limite e parada que mata o processo, saída com tamanho máximo.
- **Segredo não vaza para o relatório:** Gitleaks com `--redact`; do Trivy só o trecho já mascarado; tudo passa pela
  redação do app antes de gravar.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .erros import Negado
from .limites import ExecucaoParada, LimiteDoAlvo
from .passivo import Achado, ResultadoChecagem
from .redacao import redigir_texto

MAX_SAIDA = 20 * 1024 * 1024  # relatório JSON maior que isto é recusado
MAX_ACHADOS_POR_PASTA = 500
MAX_ERRO = 1024 * 1024  # a saída de erro também tem teto (é lida só no fim)
MAX_ITENS_CONFERIDOS = 200_000  # itens da pasta conferidos antes de rodar (arquivo só na nuvem)
PROXY_MORTO = "http://127.0.0.1:9"  # porta "discard": nada escuta; qualquer HTTP da ferramenta falha na hora


class FerramentaIndisponivel(Negado):
    pass


@dataclass(frozen=True)
class Binario:
    id: str
    nome: str
    versao: str
    relativo: str            # dentro da pasta de ferramentas
    sha256: dict             # sistema -> sha256 do executável
    finalidade: str
    risco: str
    instalacao: str = ""     # "" = executável solto na pasta de ferramentas; "pip" = pacote do pip (ver pasta_semgrep)


# sha256 dos executáveis instalados (conferidos com os checksums oficiais quando foram instalados)
BINARIOS: dict[str, Binario] = {
    "gitleaks": Binario("gitleaks", "Gitleaks", "8.30.1", "gitleaks-8.30.1/bin/gitleaks.exe",
                        {"win32-amd64": "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c"},
                        "segredos no código (chaves, tokens, senhas) numa pasta local", "R0"),
    "trivy": Binario("trivy", "Trivy", "0.76.1", "trivy-0.76.1/bin/trivy.exe",
                     {"win32-amd64": "94618922c9eb324d7099bf217b01504bfc1f87a0d46d6008cb24ec89b1d1a4bb"},
                     "dependências com vulnerabilidade conhecida, configuração insegura (Dockerfile, IaC) e segredos",
                     "R0"),
    # pacote do pip: o sha256 fixado é o da INSTALAÇÃO (o semgrep.exe, o pyvenv.cfg e todo o pacote semgrep, com o
    # semgrep-core.exe): ver _sha256_instalacao. As dependências do pacote (click, rich…) não entram: quem consegue
    # escrever nelas já roda programa como o usuário.
    "semgrep": Binario("semgrep", "Semgrep", "1.182.1", "Scripts/semgrep.exe",
                       {"win32-amd64": "d730b278e3ef297f40bda30c5d949c440eeaa6043a4e21785d854faed43d0189"},
                       "padrões inseguros no código (injeção, desserialização, criptografia fraca…), com regras locais",
                       "R0", instalacao="pip"),
}
FERRAMENTAS_CODIGO = frozenset(BINARIOS)

# regras do Semgrep, baixadas uma vez do registro público (semgrep.dev/c/p/<pacote>) em 16/12/2026; sha256 fixado
PASTA_REGRAS_SEMGREP = "semgrep-regras-2026-12-16"
REGRAS_SEMGREP = {
    "python.yml": "fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76",
    "javascript.yml": "745b13761f38588a36695be1da76b251369d4f6f61c22122a21e4386eae46b90",   # vale para TypeScript
    "owasp-top-ten.yml": "db84daca6b4e14aac73db192bed82a093026feafb7f7c8b25c92c1354aeb072a",
}


def sistema() -> str:
    maquina = platform.machine().lower()
    return f"{sys.platform}-{'amd64' if maquina in ('amd64', 'x86_64') else maquina}"


def pasta_ferramentas() -> Path:
    return Path(os.environ.get("SENTINELSCOPE_PASTA_FERRAMENTAS") or Path.home() / ".ferramentas-seguranca")


def pasta_semgrep() -> Path:
    """O ambiente do pip com o Semgrep (o mesmo da varredura do Rêmora)."""
    return Path(os.environ.get("SENTINELSCOPE_SEMGREP") or Path.home() / ".venvs" / "semgrep")


def _local(b: "Binario") -> Path:
    return (pasta_semgrep() if b.instalacao == "pip" else pasta_ferramentas()) / b.relativo


def _arquivos_instalacao(raiz: Path) -> list[Path]:
    pacote = raiz / "Lib" / "site-packages" / "semgrep"
    if not pacote.is_dir():
        pacote = next((p for p in (raiz / "lib").glob("python3*/site-packages/semgrep") if p.is_dir()), pacote)
    dentro = [p for p in pacote.rglob("*") if p.is_file() and "__pycache__" not in p.relative_to(raiz).parts]
    return sorted([raiz / "pyvenv.cfg", raiz / "Scripts" / "semgrep.exe", *dentro],
                  key=lambda p: p.relative_to(raiz).as_posix())


def _sha256_instalacao(raiz: Path) -> str:
    """Um sha256 da instalação inteira: o caminho e o sha256 de cada arquivo, em ordem (falta de arquivo = outro valor)."""
    h = hashlib.sha256()
    for p in _arquivos_instalacao(raiz):
        h.update(p.relative_to(raiz).as_posix().encode("utf-8") + b"\0" + _sha256(p).encode("ascii") + b"\n")
    return h.hexdigest()


def _assinatura_instalacao(raiz: Path) -> tuple:
    """Para o cache da lista da interface: quantos arquivos, tamanho e a data mais nova (sem ler o conteúdo)."""
    arquivos = _arquivos_instalacao(raiz)
    infos = [p.stat() for p in arquivos]
    return (str(raiz), len(arquivos), sum(i.st_size for i in infos), max((i.st_mtime_ns for i in infos), default=0))


def regras_semgrep() -> dict[str, bytes]:
    """As regras conferidas (nome -> conteúdo). Faltando ou trocada: FerramentaIndisponivel."""
    pasta = pasta_ferramentas() / PASTA_REGRAS_SEMGREP
    saida = {}
    for nome, esperado in REGRAS_SEMGREP.items():
        try:
            dados = (pasta / nome).read_bytes()
        except OSError:
            raise FerramentaIndisponivel(f"Semgrep: faltam as regras locais ({PASTA_REGRAS_SEMGREP}/{nome})") from None
        if hashlib.sha256(dados).hexdigest() != esperado:
            raise FerramentaIndisponivel(f"Semgrep: a regra {nome} não é a fixada (sha256 diferente); não roda")
        saida[nome] = dados
    return saida


def _sha256(arquivo: Path) -> str:
    h = hashlib.sha256()
    with open(arquivo, "rb") as f:
        for bloco in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloco)
    return h.hexdigest()


_conferidos: dict[tuple, str] = {}  # (caminho, tamanho, mtime) -> sha256 (para a lista da interface não ler 100 MB)


def conferir(id_ferramenta: str, *, usar_cache: bool = False) -> Path:
    """Devolve o executável conferido, ou levanta FerramentaIndisponivel com o motivo. Antes de rodar, sempre sem
    cache: o arquivo é lido e o sha256 comparado de novo."""
    b = BINARIOS.get(id_ferramenta)
    if b is None:
        raise FerramentaIndisponivel(f"ferramenta de código desconhecida: {id_ferramenta}")
    esperado = b.sha256.get(sistema())
    if not esperado:
        raise FerramentaIndisponivel(f"{b.nome} {b.versao}: sem sha256 fixado para este sistema ({sistema()})")
    exe = _local(b)
    try:
        info = exe.stat()
        if b.instalacao == "pip":
            raiz = pasta_semgrep()
            chave = _assinatura_instalacao(raiz)
        else:
            chave = (str(exe), info.st_size, info.st_mtime_ns)
    except OSError:
        raise FerramentaIndisponivel(f"{b.nome} {b.versao} não está instalado em {exe}") from None
    real = _conferidos.get(chave) if usar_cache else None
    if real is None:
        try:
            real = _sha256_instalacao(raiz) if b.instalacao == "pip" else _sha256(exe)
        except OSError:
            raise FerramentaIndisponivel(f"{b.nome} {b.versao}: não deu para ler a instalação") from None
        _conferidos[chave] = real
    if real != esperado:
        raise FerramentaIndisponivel(f"{b.nome}: o executável não é o fixado (sha256 diferente); não roda")
    if id_ferramenta == "semgrep":
        regras_semgrep()
    return exe


@contextmanager
def _abrir_sem_escrita(arquivo: Path):
    """Abre para leitura e, no Windows, sem deixar ninguém escrever, apagar ou renomear enquanto estiver aberto
    (compartilha só a leitura). O que se confere é o que fica travado até o processo começar."""
    if os.name != "nt":
        with open(arquivo, "rb") as f:
            yield f
        return
    import ctypes
    import msvcrt
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE]
    GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING = 0x80000000, 0x1, 3
    h = k.CreateFileW(str(arquivo), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None)
    if h in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "não deu para abrir travado", str(arquivo))
    fd = msvcrt.open_osfhandle(h, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        yield f


@contextmanager
def _executavel_travado(id_ferramenta: str):
    """Confere o sha256 lendo pelo MESMO handle que segura o arquivo contra troca até o fim do bloco (o Popen roda
    dentro dele): fecha a janela entre conferir e executar."""
    b = BINARIOS[id_ferramenta]
    esperado = b.sha256.get(sistema())
    exe = conferir(id_ferramenta, usar_cache=True)  # caminho, existência e sistema com hash fixado
    if b.instalacao == "pip":
        # o lançador e o motor (semgrep-core.exe) ficam travados contra troca; a instalação é conferida de novo, sem
        # cache, já com os dois travados
        motor = next((p for p in _arquivos_instalacao(pasta_semgrep()) if p.name in ("semgrep-core.exe", "semgrep-core")),
                     None)
        if motor is None:
            raise FerramentaIndisponivel("Semgrep: o motor (semgrep-core) não está na instalação; não roda")
        try:
            travas = [_abrir_sem_escrita(exe), _abrir_sem_escrita(motor)]
            for t in travas:
                t.__enter__()
        except OSError:
            raise FerramentaIndisponivel(f"{b.nome}: não deu para abrir a instalação travada; não roda") from None
        try:
            if _sha256_instalacao(pasta_semgrep()) != esperado:
                raise FerramentaIndisponivel(f"{b.nome}: a instalação não é a fixada (sha256 diferente); não roda")
            yield exe
        finally:
            for t in reversed(travas):
                t.__exit__(None, None, None)
        return
    try:
        trava = _abrir_sem_escrita(exe)
        f = trava.__enter__()
    except OSError:
        raise FerramentaIndisponivel(f"{b.nome}: não deu para abrir o executável travado; não roda") from None
    try:
        h = hashlib.sha256()
        for bloco in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloco)
        if h.hexdigest() != esperado:
            raise FerramentaIndisponivel(f"{b.nome}: o executável não é o fixado (sha256 diferente); não roda")
        yield exe
    finally:
        trava.__exit__(None, None, None)


# LOW 5: Job Object (Windows): se o app morrer, o Windows fecha o handle e mata a ferramenta junto
def _conter(proc):
    """Põe o processo num Job Object com KILL_ON_JOB_CLOSE. Devolve o handle do trabalho (ou None fora do Windows ou
    se o sistema recusar: aí vale só a parada normal, que já mata o processo)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class Basico(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Io(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount",
                                                         "OtherOperationCount", "ReadTransferCount",
                                                         "WriteTransferCount", "OtherTransferCount")]

        class Estendido(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basico), ("IoInfo", Io), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        trabalho = k.CreateJobObjectW(None, None)
        if not trabalho:
            return None
        info = Estendido()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(trabalho, 9, ctypes.byref(info), ctypes.sizeof(info)) or \
                not k.AssignProcessToJobObject(trabalho, int(proc._handle)):
            k.CloseHandle(trabalho)
            return None
        return trabalho
    except (AttributeError, OSError, ValueError):
        return None


def _fechar_trabalho(trabalho) -> None:
    if trabalho:
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle(trabalho)


# MEDIUM: arquivo "só na nuvem" (OneDrive e parecidos): abrir baixaria da internet
_SO_NA_NUVEM = 0x400000 | 0x40000 | 0x1000  # RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN, OFFLINE


def _atributos(entrada) -> int:
    """Atributos do Windows vindos da própria listagem da pasta (não abre o arquivo; fora do Windows: 0)."""
    return getattr(entrada.stat(follow_symlinks=False), "st_file_attributes", 0)


def motivo_fora_do_disco(pasta: Path) -> str:
    """'' se tudo da pasta está no disco; senão o motivo da recusa. Percorre sem seguir ligações e sem abrir arquivo."""
    pendentes, itens, na_nuvem = [pasta], 0, 0
    while pendentes:
        try:
            with os.scandir(pendentes.pop()) as it:
                for e in it:
                    itens += 1
                    if itens > MAX_ITENS_CONFERIDOS:
                        return (f"pasta com mais de {MAX_ITENS_CONFERIDOS} itens: não dá para conferir se tem "
                                "arquivo só na nuvem; escolha uma subpasta")
                    try:
                        if _atributos(e) & _SO_NA_NUVEM:
                            na_nuvem += 1
                            continue
                        if e.is_dir(follow_symlinks=False):
                            pendentes.append(e.path)
                    except OSError:
                        continue
        except OSError:
            continue
    if na_nuvem:
        return (f"{na_nuvem} arquivo(s) só na nuvem (OneDrive ou parecido): ler baixaria da internet. Marque a "
                "pasta como 'Manter sempre neste dispositivo' ou escolha outra")
    return ""


def situacao(id_ferramenta: str) -> dict:
    b = BINARIOS[id_ferramenta]
    try:
        conferir(id_ferramenta, usar_cache=True)
        return {"ligada": True, "versao": b.versao, "motivo_desligada": ""}
    except FerramentaIndisponivel as e:
        return {"ligada": False, "versao": b.versao, "motivo_desligada": str(e)}


def pasta_cache_trivy() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "trivy"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "trivy"


def data_base_trivy() -> str:
    """Quando a base de vulnerabilidades local foi gerada (ela não é atualizada: a rede externa fica desligada)."""
    try:
        meta = json.loads((pasta_cache_trivy() / "db" / "metadata.json").read_text(encoding="utf-8"))
        return str(meta.get("UpdatedAt", ""))[:10] or "desconhecida"
    except (OSError, ValueError):
        return "desconhecida"


CONFIG_GITLEAKS = "gitleaks-sentinelscope.toml"
TOML_GITLEAKS = "# regras do próprio Gitleaks, sem lista de exceções da pasta analisada\n[extend]\nuseDefault = true\n"


def argumentos(id_ferramenta: str, exe: Path, pasta: Path, saida: Path, tempo_limite_s: int) -> list[str]:
    if id_ferramenta == "gitleaks":
        # --exit-code 0: achar segredo não é erro do processo; --redact: o segredo não sai no relatório.
        # --config e --gitleaks-ignore-path apontam para a pasta de trabalho (temporária, do app): o .gitleaks.toml e
        # o .gitleaksignore da pasta analisada NÃO valem (quem escreve o código não escolhe o que a análise esconde),
        # e --ignore-gitleaks-allow desliga o comentário "gitleaks:allow" pelo mesmo motivo.
        trabalho = saida.parent
        return [str(exe), "dir", str(pasta), "--no-banner", "--redact", "--report-format", "json",
                "--report-path", str(saida), "--log-level", "warn", "--exit-code", "0",
                "--config", str(trabalho / CONFIG_GITLEAKS), "--gitleaks-ignore-path", str(trabalho),
                "--ignore-gitleaks-allow", "--max-target-megabytes", "5", "--timeout", str(tempo_limite_s)]
    if id_ferramenta == "trivy":
        return [str(exe), "fs", "--scanners", "vuln,secret,misconfig", "--skip-db-update", "--skip-java-db-update",
                "--skip-check-update", "--skip-version-check", "--offline-scan", "--disable-telemetry", "--quiet",
                "--format", "json", "--output", str(saida), "--cache-dir", str(pasta_cache_trivy()),
                # exceções só da pasta de trabalho (vazia): o .trivyignore da pasta analisada não vale
                "--ignorefile", str(saida.parent / ".trivyignore"),
                "--timeout", f"{tempo_limite_s}s", str(pasta)]
    if id_ferramenta == "semgrep":
        # regras só as cópias conferidas na pasta de trabalho; sem métricas, sem checar versão, sem a nuvem; o
        # .gitignore/.semgrepignore e os comentários "nosemgrep" da pasta analisada NÃO valem
        regras = sorted((saida.parent / "regras").glob("*.yml"))
        return [str(exe), "scan", *[a for r in regras for a in ("--config", str(r))], "--metrics=off",
                "--disable-version-check", "--oss-only", "--no-git-ignore", "--x-ignore-semgrepignore-files",
                "--disable-nosem", "--json", "--output", str(saida), "--quiet", "--jobs", "2",
                "--timeout", "30", "--max-target-bytes", "1000000", str(pasta)]
    raise FerramentaIndisponivel(f"ferramenta de código desconhecida: {id_ferramenta}")


def ambiente(trabalho: Path, proxy: str = PROXY_MORTO) -> dict:
    """Ambiente mínimo: nada das variáveis do usuário (chaves de API, tokens) chega à ferramenta."""
    amb = {"TEMP": str(trabalho), "TMP": str(trabalho), "TMPDIR": str(trabalho), "HOME": str(trabalho),
           "USERPROFILE": str(trabalho), "XDG_CONFIG_HOME": str(trabalho), "XDG_CACHE_HOME": str(trabalho),
           "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy, "http_proxy": proxy,
           "https_proxy": proxy, "all_proxy": proxy, "NO_PROXY": "", "no_proxy": "",
           "GITLEAKS_CONFIG": "", "GITLEAKS_CONFIG_TOML": "", "TRIVY_INSECURE": "false",
           "LOCALAPPDATA": str(trabalho), "APPDATA": str(trabalho),
           "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_RULES": ""}
    if os.name == "nt":
        raiz = os.environ.get("SystemRoot", r"C:\Windows")
        amb |= {"SystemRoot": raiz, "WINDIR": raiz, "PATH": str(Path(raiz) / "System32")}
    else:
        amb["PATH"] = "/usr/bin:/bin"
    return {k: v for k, v in amb.items() if v is not None}


def _tamanho(arquivo: Path) -> int:
    try:
        return arquivo.stat().st_size
    except OSError:
        return 0


@dataclass
class Execucao:
    codigo_saida: int
    relatorio: object
    segundos: float
    erro: str


def rodar(id_ferramenta: str, pasta: Path, *, tempo_limite_s: float, parar=lambda: False,
          proxy: str = PROXY_MORTO) -> Execucao:
    """Roda a ferramenta conferida sobre a pasta. `parar()` verdadeiro mata o processo (botão Parar, desligar)."""
    limite = max(1, int(tempo_limite_s))
    with tempfile.TemporaryDirectory(prefix="sentinelscope-") as tmp:
        trabalho = Path(tmp)
        saida = trabalho / "relatorio.json"
        erro_arq = trabalho / "erro.txt"
        if id_ferramenta == "gitleaks":
            (trabalho / CONFIG_GITLEAKS).write_text(TOML_GITLEAKS, encoding="utf-8")
        elif id_ferramenta == "semgrep":  # cópia das regras conferidas: trocar o original no meio não muda nada
            (trabalho / "regras").mkdir()
            for nome, dados in regras_semgrep().items():
                (trabalho / "regras" / nome).write_bytes(dados)
        else:  # o Trivy exige que o --ignorefile exista: vazio, sem exceção nenhuma
            (trabalho / ".trivyignore").write_bytes(b"")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        inicio = time.monotonic()
        trabalho_job = None
        with open(erro_arq, "wb") as erro_f:
            with _executavel_travado(id_ferramenta) as exe:  # sha256 conferido no handle que segura até o Popen
                args = argumentos(id_ferramenta, exe, pasta, saida, limite)
                proc = subprocess.Popen(args, cwd=trabalho, env=ambiente(trabalho, proxy), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=erro_f, creationflags=flags)
            trabalho_job = _conter(proc)
            try:
                while proc.poll() is None:
                    if parar():
                        raise ExecucaoParada("parada durante a análise")
                    if time.monotonic() - inicio > limite + 5:
                        raise TimeoutError(f"{id_ferramenta} passou do tempo-limite ({limite} s)")
                    if _tamanho(saida) > MAX_SAIDA or _tamanho(erro_arq) > MAX_ERRO:
                        raise RuntimeError(f"saída do {id_ferramenta} grande demais (máximo "
                                           f"{MAX_SAIDA // 1048576} MB): parada no meio")
                    time.sleep(0.1)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(10)
                _fechar_trabalho(trabalho_job)
        segundos = round(time.monotonic() - inicio, 2)
        erro = redigir_texto(erro_arq.read_bytes()[:2000].decode("utf-8", "replace")).strip()
        if proc.returncode != 0:
            raise RuntimeError(f"{id_ferramenta} saiu com código {proc.returncode}: {erro[:300]}")
        if not saida.exists():
            raise RuntimeError(f"{id_ferramenta} não gerou o relatório")
        if saida.stat().st_size > MAX_SAIDA:
            raise RuntimeError(f"relatório do {id_ferramenta} grande demais (máximo {MAX_SAIDA // 1048576} MB)")
        try:
            relatorio = json.loads(saida.read_text(encoding="utf-8") or "null")
        except ValueError:
            raise RuntimeError(f"relatório do {id_ferramenta} não é JSON") from None
        return Execucao(proc.returncode, relatorio, segundos, erro)


# ------------------------------------------------------------------ relatório -> achados

SEVERIDADE = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baixa"}


def _curto(texto, n: int = 300) -> str:
    return redigir_texto(str(texto or "")).strip()[:n]


def _relativo(arquivo: str, pasta: Path) -> str:
    try:
        return Path(arquivo).resolve().relative_to(pasta).as_posix()
    except (ValueError, OSError):
        return Path(str(arquivo)).name  # fora da pasta (não devia): só o nome, nunca o caminho de fora


def achados_gitleaks(relatorio, pasta: Path) -> list[Achado]:
    if relatorio is None:
        return []
    if not isinstance(relatorio, list):
        raise RuntimeError("relatório do gitleaks fora do formato esperado (lista)")
    saida = []
    for v in relatorio[:MAX_ACHADOS_POR_PASTA]:
        if not isinstance(v, dict):
            continue
        regra = _curto(v.get("RuleID"), 80) or "desconhecida"
        local = f"{_relativo(v.get('File', ''), pasta)}:{int(v.get('StartLine') or 0)}"
        saida.append(Achado(
            regra_id=f"gitleaks/{regra}", titulo=f"Possível segredo no código ({regra})", severidade="alta",
            confianca="media", ativo=str(pasta), local=local,
            descricao=_curto(v.get("Description"), 600) or "Texto com forma de segredo.",
            impacto="Quem lê o código (ou o histórico do git) lê o segredo; se for real, trate como vazado.",
            recomendacao="Confirme se é real. Se for, revogue e gere outro, e tire do código (variável de ambiente "
                         "ou cofre) e do histórico do git.",
            limitacoes="Regra por padrão de texto: pode ser falso positivo (exemplo, teste, valor fictício). Só os "
                       "arquivos da pasta; o histórico do git não é lido nesta etapa.",
            # sem o Match: com regra de secretGroup própria ele pode trazer o segredo inteiro (só regra e lugar)
            evidencia=f"regra {regra} em {local}",
            por_url=True))
    return saida


SEVERIDADE_SEMGREP = {"ERROR": "alta", "WARNING": "media", "INFO": "baixa"}
CONFIANCA_SEMGREP = {"HIGH": "alta", "MEDIUM": "media", "LOW": "baixa"}


def achados_semgrep(relatorio, pasta: Path) -> list[Achado]:
    """Só regra, lugar, mensagem e as referências da regra: o trecho do código nunca é guardado."""
    if relatorio is None:
        return []
    if not isinstance(relatorio, dict) or not isinstance(relatorio.get("results", []), list):
        raise RuntimeError("relatório do semgrep fora do formato esperado (objeto com results)")
    saida = []
    for r in relatorio.get("results", [])[:MAX_ACHADOS_POR_PASTA]:
        if not isinstance(r, dict):
            continue
        regra = _curto(r.get("check_id"), 160) or "desconhecida"
        inicio = r.get("start") if isinstance(r.get("start"), dict) else {}
        local = f"{_relativo(r.get('path', ''), pasta)}:{int(inicio.get('line') or 0)}"
        extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        cwe = meta.get("cwe")
        cwe = ", ".join(_curto(c, 120) for c in (cwe if isinstance(cwe, list) else [cwe]) if c)[:240]
        refs = meta.get("references")
        refs = [_curto(x, 200) for x in (refs if isinstance(refs, list) else []) if isinstance(x, str)][:3]
        saida.append(Achado(
            regra_id=f"semgrep/{regra}", titulo=f"Padrão inseguro no código ({regra.rsplit('.', 1)[-1]})",
            severidade=SEVERIDADE_SEMGREP.get(str(extra.get("severity", "")).upper(), "informativa"),
            confianca=CONFIANCA_SEMGREP.get(str(meta.get("confidence", "")).upper(), "media"),
            ativo=str(pasta), local=local,
            descricao=_curto(extra.get("message"), 600) or "Trecho que casa com uma regra de segurança.",
            impacto=(f"Classe da falha: {cwe}." if cwe else "Depende de como o trecho é usado.")
                    + " Se a entrada vier de fora (usuário, rede, arquivo), pode virar vulnerabilidade.",
            recomendacao="Leia o trecho apontado e confirme se a entrada pode vir de fora; corrija como a regra indica"
                         + (f" (referências: {'; '.join(refs)})" if refs else "") + ".",
            limitacoes="Análise estática por padrão: pode ser falso positivo (entrada que nunca vem de fora) e não vê "
                       f"tudo. Regras locais de {PASTA_REGRAS_SEMGREP[-10:]} (python, javascript/typescript, "
                       "owasp-top-ten); os comentários nosemgrep, o .semgrepignore e o .gitignore da pasta não valem.",
            evidencia=f"regra {regra} em {local}" + (f"; {cwe}" if cwe else ""),
            por_url=True))
    return saida


def achados_trivy(relatorio, pasta: Path, data_base: str) -> list[Achado]:
    if relatorio is None:
        return []
    if not isinstance(relatorio, dict):
        raise RuntimeError("relatório do trivy fora do formato esperado (objeto)")
    saida = []
    for r in relatorio.get("Results") or []:
        if not isinstance(r, dict):
            continue
        alvo = _relativo(str(pasta / str(r.get("Target", ""))), pasta)
        for v in r.get("Vulnerabilities") or []:
            pacote, versao = _curto(v.get("PkgName"), 100), _curto(v.get("InstalledVersion"), 60)
            vid = _curto(v.get("VulnerabilityID"), 60)
            corrigida = _curto(v.get("FixedVersion"), 120)
            saida.append(Achado(
                regra_id=f"trivy/{vid}", titulo=f"{pacote} {versao} com vulnerabilidade conhecida ({vid})",
                severidade=SEVERIDADE.get(str(v.get("Severity", "")).upper(), "informativa"), confianca="alta",
                ativo=str(pasta), local=f"{alvo} ({pacote}@{versao})",
                descricao=_curto(v.get("Title") or v.get("Description"), 600),
                impacto="Dependência com falha publicada: o risco real depende de como o projeto usa o pacote.",
                recomendacao=f"Atualize para uma versão corrigida ({corrigida})." if corrigida else
                             "Sem versão corrigida na base: avalie trocar o pacote ou mitigar.",
                limitacoes=f"Base de vulnerabilidades local de {data_base}, sem atualizar (a rede externa fica "
                           "desligada): falhas publicadas depois disso não aparecem. Só o que o arquivo de "
                           "dependências declara.",
                evidencia=f"{alvo}: {pacote} {versao}; {vid}; corrigida em: {corrigida or 'sem versão'}; "
                          f"{_curto(v.get('PrimaryURL'), 200)}",
                por_url=True))
        for s in r.get("Secrets") or []:
            regra = _curto(s.get("RuleID"), 80)
            local = f"{alvo}:{int(s.get('StartLine') or 0)}"
            saida.append(Achado(
                regra_id=f"trivy-segredo/{regra}", titulo=f"Possível segredo no código ({_curto(s.get('Title'), 120)})",
                severidade=SEVERIDADE.get(str(s.get("Severity", "")).upper(), "informativa"), confianca="media",
                ativo=str(pasta), local=local, descricao=f"O Trivy achou um texto com forma de segredo ({regra}).",
                impacto="Quem lê o código lê o segredo; se for real, trate como vazado.",
                recomendacao="Confirme se é real; se for, revogue, gere outro e tire do código.",
                limitacoes="Regra por padrão de texto: pode ser falso positivo.",
                evidencia=f"{local}: {_curto(s.get('Match'), 200)} (mascarado pelo Trivy)", por_url=True))
        for m in r.get("Misconfigurations") or []:
            if str(m.get("Status", "FAIL")).upper() != "FAIL":
                continue
            mid = _curto(m.get("ID") or m.get("AVDID"), 40)
            linha = (m.get("CauseMetadata") or {}).get("StartLine")
            local = f"{alvo}:{int(linha)}" if linha else alvo
            saida.append(Achado(
                regra_id=f"trivy-config/{mid}", titulo=_curto(m.get("Title"), 200) or mid,
                severidade=SEVERIDADE.get(str(m.get("Severity", "")).upper(), "informativa"), confianca="alta",
                ativo=str(pasta), local=local, descricao=_curto(m.get("Description"), 600),
                impacto=_curto(m.get("Message"), 400) or "Configuração fora da boa prática.",
                recomendacao=_curto(m.get("Resolution"), 400) or "Veja a regra na documentação do Trivy.",
                limitacoes="Checagens embutidas da versão instalada (sem atualizar).",
                evidencia=f"{local}: {mid}; {_curto(m.get('Message'), 200)}", por_url=True))
    return saida[:MAX_ACHADOS_POR_PASTA]


def _linhas_de_excecao(arquivo: Path) -> int:
    try:
        with open(arquivo, "rb") as f:
            texto = f.read(256 * 1024).decode("utf-8", "replace")
    except OSError:
        return 0
    return sum(1 for linha in texto.splitlines() if linha.strip() and not linha.lstrip().startswith("#"))


def avisos_da_pasta(id_ferramenta: str, pasta: Path) -> list[Achado]:
    """O que a própria pasta traz para mudar a regra da ferramenta. O app passa a regra dele (--config,
    --gitleaks-ignore-path, --ignore-gitleaks-allow, --ignorefile) e esses arquivos NÃO valem, com uma exceção que
    não se desliga: o Gitleaks sempre honra o .gitleaksignore da raiz da pasta analisada."""
    def aviso(nome, severidade, descricao, impacto, recomendacao, evidencia):
        return Achado(regra_id=f"{id_ferramenta}/configuracao-da-pasta", titulo=f"A pasta traz configuração própria "
                      f"({nome})", severidade=severidade, confianca="alta", ativo=str(pasta), local=nome,
                      descricao=descricao, impacto=impacto, recomendacao=recomendacao,
                      limitacoes="Só olha a raiz da pasta; não interpreta as regras do arquivo.", evidencia=evidencia,
                      por_url=True)
    saida = []
    if id_ferramenta == "gitleaks" and (pasta / ".gitleaksignore").is_file():
        n = _linhas_de_excecao(pasta / ".gitleaksignore")
        saida.append(aviso(
            ".gitleaksignore", "media",
            "O Gitleaks sempre aplica o .gitleaksignore da raiz da pasta analisada, e o app não consegue desligar "
            "isso (nem escreve na pasta): cada linha dele esconde um achado desta análise.",
            "Um segredo real pode estar fora do relatório porque alguém o pôs nessa lista.",
            "Leia o .gitleaksignore e confirme que cada linha é falso positivo de verdade; para ver tudo, analise uma "
            "cópia da pasta sem esse arquivo.",
            f".gitleaksignore na raiz, com {n} linha(s) de exceção"))
    nao_aplicados = {"gitleaks": (".gitleaks.toml",), "trivy": (".trivyignore", "trivy.yaml"),
                     "semgrep": (".semgrepignore",)}
    for nome in nao_aplicados.get(id_ferramenta, ()):
        if (pasta / nome).is_file():
            saida.append(aviso(
                nome, "informativa",
                f"A pasta traz {nome}, mas o app não aplica: roda com as regras padrão da ferramenta, sem as exceções "
                "da pasta (quem escreve o código não escolhe o que a análise esconde).",
                "Nenhum: os achados que esse arquivo esconderia aparecem no relatório.",
                f"Se as exceções do {nome} têm motivo, marque os achados como falso positivo na triagem.",
                f"{nome} presente na raiz da pasta (não aplicado)"))
    return saida


class AnaliseCodigo:
    """Mesmo jeito da ChecagemPassiva (o serviço usa as duas igual): cada pasta passa pelo escopo, entra pela porta
    do controle (pausa, parada, tetos: uma rodada da ferramenta conta como uma requisição) e vira achados."""

    def __init__(self, ferramenta: str, escopo, controle, *, registrar, antes_de_cada, proxy: str = PROXY_MORTO):
        if ferramenta not in FERRAMENTAS_CODIGO:
            raise FerramentaIndisponivel(f"ferramenta de código desconhecida: {ferramenta}")
        self.ferramenta = ferramenta
        self.escopo = escopo
        self.controle = controle
        self.registrar = registrar
        self.antes_de_cada = antes_de_cada
        self.proxy = proxy

    def executar(self, alvos: list[str], ao_terminar_alvo=None) -> ResultadoChecagem:
        res = ResultadoChecagem()
        vistos: dict[str, Achado] = {}
        entregues: set[str] = set()
        try:
            for alvo in alvos:
                self._uma_pasta(res, alvo, vistos)
                res.alvos_feitos.append(alvo)
                if ao_terminar_alvo is not None:
                    novos = [a for k, a in vistos.items() if k not in entregues]
                    entregues.update(a.chave_dedup for a in novos)
                    ao_terminar_alvo(alvo, novos, res)
        except ExecucaoParada as e:
            res.parada = str(e)
            self.registrar(acao="execucao.interrompida", resultado="ok", detalhes={"motivo": str(e)})
        except FerramentaIndisponivel as e:  # executável trocado ou sumiu no meio: para tudo
            res.parada = str(e)
            self.registrar(acao="ferramenta.recusada", resultado="negado", detalhes={"motivo": str(e)})
        res.achados = list(vistos.values())
        return res

    def _uma_pasta(self, res: ResultadoChecagem, alvo: str, vistos: dict) -> None:
        self.antes_de_cada()
        decisao = self.escopo.verificar_pasta(alvo)  # de novo na hora: a pasta pode ter virado outra coisa
        if not decisao.permitido:
            res.bloqueios.append({"alvo": _curto(alvo, 300), "motivo": decisao.motivo})
            self.registrar(acao="pasta.bloqueada", resultado="bloqueado",
                           detalhes={"alvo": _curto(alvo, 300), "motivo": decisao.motivo})
            return
        pasta = Path(decisao.alvo)
        motivo = motivo_fora_do_disco(pasta)
        if motivo:
            res.bloqueios.append({"alvo": _curto(alvo, 300), "motivo": motivo})
            self.registrar(acao="pasta.bloqueada", resultado="bloqueado",
                           detalhes={"alvo": _curto(alvo, 300), "motivo": motivo})
            return
        b = BINARIOS[self.ferramenta]
        try:
            with self.controle.requisicao(str(pasta)):
                self.antes_de_cada()
                self.registrar(acao="requisicao.tentada", resultado="ok",
                               detalhes={"ferramenta": self.ferramenta, "versao": b.versao, "ativo": str(pasta)})
                feito = rodar(self.ferramenta, pasta, tempo_limite_s=self.controle.restante_s(),
                              parar=lambda: self.controle.estado == "parada", proxy=self.proxy)
        except LimiteDoAlvo as e:
            res.erros.append({"alvo": str(pasta), "erro": str(e)})
            return
        except (RuntimeError, TimeoutError, OSError) as e:
            if isinstance(e, ExecucaoParada):
                raise
            erro = {"alvo": str(pasta), "erro": _curto(f"{type(e).__name__}: {e}", 400)}
            res.erros.append(erro)
            self.registrar(acao="ferramenta.erro", resultado="erro", detalhes=erro)
            return
        res.requisicoes += 1
        if self.ferramenta == "gitleaks":
            novos = achados_gitleaks(feito.relatorio, pasta)
        elif self.ferramenta == "semgrep":
            novos = achados_semgrep(feito.relatorio, pasta)
        else:
            novos = achados_trivy(feito.relatorio, pasta, data_base_trivy())
        novos += avisos_da_pasta(self.ferramenta, pasta)
        for a in novos:
            vistos.setdefault(a.chave_dedup, a)
        self.registrar(acao="ferramenta.executar", resultado="ok",
                       detalhes={"ferramenta": self.ferramenta, "versao": b.versao, "ativo": str(pasta),
                                 "segundos": feito.segundos, "achados": len(novos)})
