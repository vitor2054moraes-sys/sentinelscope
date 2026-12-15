"""Guarda de privacidade do repositório (regra do usuário: NUNCA dados privados no git).

Roda sozinho antes de cada commit (.githooks/pre-commit), na mensagem do
commit (.githooks/commit-msg) e antes de qualquer `git push` (.githooks/pre-push,
que confere commit por commit: autor, mensagem e arquivos). Adaptada da guarda
do kit-seguranca (copiada do Atlas de Engenharia); para varrer tudo o que já está versionado, rode com --tudo.

O que bloqueia
--------------
1. Arquivos de segredo: .env (qualquer variação, exceto .env.example),
   credentials.json, token.json, chaves .pem/.key/.p12.
2. Os dados privados do PRÓPRIO usuário, descobertos na hora (nunca escritos
   aqui): o e-mail do `git config --global`, os valores do .env da raiz e dos
   .env listados em `.git/info/envs-privados` (um caminho por linha; aceita
   %VARIAVEL%), e termos extras em `.git/info/termos-privados` (um por linha).
   Nenhum desses dois arquivos é versionado.
3. Caminhos com o usuário do Windows (C:\\Users\\<nome>\\...) — use %USERPROFILE%.
4. Qualquer e-mail fora da lista de exemplos permitidos.

Uso manual:  python .githooks/privacidade.py --tudo     (varre os arquivos versionados)
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
SEGREDOS = re.compile(r"(^|/)(\.env(\..+)?|credentials\.json|token\.json|[^/]+\.(pem|key|p12|pfx|db|sqlite3?|db-wal|db-shm"
                      r"|chave|ancora|log)|primeiro-acesso\.txt)$|(^|/)(dados_app|\.local)/", re.I)
PERMITIDOS_NOME = {".env.example"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
EMAILS_OK = re.compile(r"(seu@email\.com|you@example\.com|noreply@anthropic\.com|@example\.(com|org|net)|\.invalid$"
                       r"|@users\.noreply\.github\.com$)", re.I)
CAMINHO_USUARIO = re.compile(r"[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}(?![<%$])[^\\/\s\"'`<>]+", re.I)
TERCEIROS: tuple[str, ...] = ()   # pastas de código de terceiros dispensadas da regra 4 (aqui, nenhuma)
MAX_BYTES = 5_000_000


def _git(*args: str) -> str:
    r = subprocess.run(["git", *args], cwd=RAIZ, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout


def _pasta_git() -> Path:
    """A pasta do repositório git. Com o .git fora da pasta do projeto (um arquivo `gitdir:`, como quando o
    repositório sai do OneDrive), `RAIZ / ".git"` é um arquivo: quem diz onde fica é o próprio git."""
    d = _git("rev-parse", "--git-common-dir").strip()
    if not d:
        return RAIZ / ".git"
    p = Path(d)
    return p if p.is_absolute() else RAIZ / p


def termos_privados() -> list[str]:
    """Valores sensíveis lidos NA HORA (nunca gravados no repositório)."""
    termos: set[str] = set()
    email = _git("config", "--global", "user.email").strip()
    if "@" in email and not EMAILS_OK.search(email):
        termos.add(email)
    # o .env da raiz (ignorado pelo git) e os de fora listados num arquivo local que nunca é versionado
    locais = [RAIZ / ".env"]
    extras = _pasta_git() / "info" / "envs-privados"
    if extras.is_file():
        locais += [Path(os.path.expandvars(linha.strip())) for linha in extras.read_text(encoding="utf-8").splitlines()
                   if linha.strip() and not linha.strip().startswith("#")]
    for env in (e for e in locais if e.exists()):
        for linha in env.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in linha and not linha.strip().startswith("#"):
                valor = linha.split("=", 1)[1].strip().strip("'\"")
                if len(valor) >= 6 and valor.lower() not in ("seu nome seu@email.com",):
                    termos.add(valor)
                    termos.update(m.group(0) for m in EMAIL.finditer(valor))
    extra = _pasta_git() / "info" / "termos-privados"
    if extra.exists():
        termos.update(t.strip() for t in extra.read_text(encoding="utf-8").splitlines() if len(t.strip()) >= 4)
    return sorted(termos, key=len, reverse=True)


def _mascarar(s: str) -> str:
    return s[:2] + "…" + s[-2:] if len(s) > 6 else "…"


def verificar_texto(caminho: str, texto: str, termos: list[str]) -> list[str]:
    erros = []
    terceiro = caminho.replace("\\", "/").startswith(TERCEIROS)
    minusculo = texto.lower()
    for t in termos:
        if t.lower() in minusculo:
            n = minusculo[: minusculo.index(t.lower())].count("\n") + 1
            erros.append(f"{caminho}:{n}: contém um dado privado seu ({_mascarar(t)})")
    for n, linha in enumerate(texto.splitlines(), 1):
        for m in CAMINHO_USUARIO.finditer(linha):
            erros.append(f"{caminho}:{n}: caminho com usuário do Windows ({m.group(0)[:12]}…) — use %USERPROFILE%")
        if not terceiro:
            for m in EMAIL.finditer(linha):
                if not EMAILS_OK.search(m.group(0)):
                    erros.append(f"{caminho}:{n}: e-mail no conteúdo ({_mascarar(m.group(0))})")
    return erros


def verificar_arquivo(caminho: str, conteudo: bytes, termos: list[str]) -> list[str]:
    nome = caminho.replace("\\", "/")
    if SEGREDOS.search(nome) and Path(nome).name not in PERMITIDOS_NOME:
        return [f"{caminho}: arquivo de segredo não pode ir para o git"]
    if len(conteudo) > MAX_BYTES or b"\x00" in conteudo[:8000]:
        return []  # binário/grande: só a regra do nome vale
    return verificar_texto(caminho, conteudo.decode("utf-8", errors="replace"), termos)


def _staged() -> list[tuple[str, bytes]]:
    nomes = [n for n in _git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split("\0") if n]
    saida = []
    for n in nomes:
        r = subprocess.run(["git", "show", f":{n}"], cwd=RAIZ, capture_output=True)
        saida.append((n, r.stdout))
    return saida


def _versionados() -> list[tuple[str, bytes]]:
    nomes = [n for n in _git("ls-files", "-z").split("\0") if n]
    return [(n, (RAIZ / n).read_bytes()) for n in nomes if (RAIZ / n).is_file()]


IDENT = re.compile(r"^(?P<nome>.*?)\s*<(?P<email>[^>]*)>")


def verificar_identidade(identidades: dict[str, str], termos: list[str]) -> list[str]:
    """O e-mail de autor/committer vai para o histórico: só identidades não pessoais
    (domínio .invalid, noreply...). Ex.: 'Dev <dev@sentinelscope.invalid>'."""
    erros = []
    for papel, ident in identidades.items():
        m = IDENT.match(ident or "")
        if not m:
            continue
        email = m.group("email")
        privado = any(t.lower() in ident.lower() for t in termos)
        if privado or ("@" in email and not EMAILS_OK.search(email)):
            erros.append(f"{papel}: o commit levaria o e-mail {_mascarar(email)} para o histórico — use a identidade "
                         "LOCAL do projeto: git config user.email <nome>@sentinelscope.invalid")
    return erros


def _identidade_atual() -> dict[str, str]:
    return {"autor": _git("var", "GIT_AUTHOR_IDENT").strip(), "committer": _git("var", "GIT_COMMITTER_IDENT").strip()}


ZERO = "0" * 40


def commits_do_push(linhas: list[str]) -> list[str]:
    """Commits que um `git push` vai enviar (entrada do hook pre-push: <ref> <sha> <ref remoto> <sha remoto>)."""
    shas: list[str] = []
    for linha in linhas:
        partes = linha.split()
        if len(partes) != 4 or partes[1] == ZERO:  # apagar ref remota não envia commits
            continue
        local, remoto = partes[1], partes[3]
        faixa = [local, "--not", "--remotes"] if remoto == ZERO else [f"{remoto}..{local}"]
        shas += [s for s in _git("rev-list", *faixa).split() if s not in shas]
    return shas


def verificar_commit(sha: str, termos: list[str]) -> list[str]:
    """Um commit inteiro: identidades, mensagem e arquivos que ele adiciona/altera."""
    curto = sha[:8]
    ident = _git("show", "-s", "--format=%an <%ae>%n%cn <%ce>", sha).splitlines()
    erros = [f"{curto} {e}" for e in verificar_identidade(dict(zip(("autor", "committer"), ident)), termos)]
    erros += [f"{curto} {e}" for e in verificar_texto("mensagem", _git("show", "-s", "--format=%B", sha), termos)]
    nomes = [n for n in _git("diff-tree", "--no-commit-id", "-r", "--root", "--name-only", "--diff-filter=ACMR", "-z",
                             sha).split("\0") if n]
    for n in nomes:
        r = subprocess.run(["git", "show", f"{sha}:{n}"], cwd=RAIZ, capture_output=True)
        erros += [f"{curto} {e}" for e in verificar_arquivo(n, r.stdout, termos)]
    return erros


def main(argv: list[str]) -> int:
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
    termos = termos_privados()
    if argv[:1] == ["--mensagem"]:
        texto = Path(argv[1]).read_text(encoding="utf-8", errors="replace")
        erros = verificar_texto("mensagem do commit", texto, termos)
    elif argv[:1] == ["--push"]:
        erros = [e for sha in commits_do_push(sys.stdin.read().splitlines()) for e in verificar_commit(sha, termos)]
    elif argv[:1] == ["--tudo"]:
        erros = [e for n, c in _versionados() for e in verificar_arquivo(n, c, termos)]
    else:  # pre-commit: arquivos preparados + quem assina o commit
        erros = verificar_identidade(_identidade_atual(), termos)
        erros += [e for n, c in _staged() for e in verificar_arquivo(n, c, termos)]
    if erros:
        print("BLOQUEADO pela regra de privacidade (nunca dados privados no git):", file=sys.stderr)
        for e in erros[:40]:
            print("  - " + e, file=sys.stderr)
        print("Corrija e tente de novo. Detalhes: .githooks/privacidade.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
