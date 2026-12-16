"""Validador de escopo: alvo fora do escopo é SEMPRE bloqueado.

Como funciona
-------------
1. A URL é lida UMA vez, por um analisador estrito (`analisar_url`). O objeto normalizado que sai daqui é o mesmo
   que o cliente HTTP usa para conectar: não existe segunda leitura que possa entender a URL de outro jeito.
2. O escopo é uma allowlist com exclusões. Toda dimensão precisa passar e a exclusão vence em qualquer uma:
   - host: `dominio` (exato) ou `curinga` (`*.empresa.example`, só subdomínios) para nomes; `ip` ou `rede` para IPs;
   - IPs: o nome é resolvido UMA vez e TODOS os IPs da resposta precisam estar nos itens `ip`/`rede`;
   - porta: a porta efetiva (explícita ou a do esquema) precisa estar nos itens `porta`;
   - URL: se o escopo tiver itens `url`, a URL alvo precisa casar com um deles (prefixo de caminho).
   - a exclusão vale para o SERVIDOR, não só para o texto do host: uma URL excluída também barra o mesmo caminho
     pelo IP ou por outro nome com o mesmo IP, e um alvo escrito como IP é barrado se um domínio excluído
     resolve para ele. Se não dá para conferir (nome excluído que não resolve, exclusão curinga com alvo IP),
     bloqueia. Para casar exclusão, `;parâmetro` de segmento é ignorado (`/admin;x=1` = `/admin`).
3. A decisão fixa os IPs conferidos. Quem conecta usa `Decisao.ip_conexao` e não resolve o nome de novo (defesa
   contra DNS rebinding entre a checagem e o uso).

Tudo o que é ambíguo é recusado, mesmo que pudesse cair dentro do escopo: `usuario@host`, barra invertida, `%` no
host, IPv4 em decimal/octal/hexadecimal/abreviado, segmentos `.`/`..`, ponto ou barra codificados no caminho.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Callable, Iterable, Sequence
from urllib.parse import unquote, urljoin

Resolvedor = Callable[[str], Sequence[str]]

EFEITOS = ("incluir", "excluir")
TIPOS = ("dominio", "curinga", "ip", "rede", "url", "porta", "pasta")  # pasta = pasta local (análise de código)
ESQUEMAS = {"http": 80, "https": 443}
MAX_URL = 2048

# Tetos para itens de INCLUSÃO (exclusão pode ser larga: só bloqueia mais).
MAX_PORTAS_POR_FAIXA = 100
PREFIXO_MIN = {  # (versão, privada?) -> menor prefixo aceito
    (4, True): 16,    # rede privada IPv4: até 65.536 endereços
    (4, False): 24,   # IPv4 público: até 256 endereços
    (6, True): 112,   # IPv6 privado (ULA/loopback): até 65.536
    (6, False): 120,  # IPv6 público: até 256
}
REDES_PRIVADAS = tuple(ipaddress.ip_network(r) for r in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"))
# Sempre proibidas, mesmo se alguém as puser no escopo: "esta rede", link-local (inclui os metadados de nuvem
# em 169.254.169.254), multicast, reservada/broadcast, não especificado e IPv4 mapeado em forma de rede.
REDES_PROIBIDAS = tuple(ipaddress.ip_network(r) for r in (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96"))

# Lista pequena e INCOMPLETA de sufixos públicos (a lista completa pede download: pergunta ao adm).
SUFIXOS_PUBLICOS = frozenset("""
com.br net.br org.br gov.br edu.br mil.br art.br blog.br app.br dev.br eco.br ind.br inf.br
co.uk org.uk gov.uk ac.uk ltd.uk plc.uk me.uk com.au net.au org.au gov.au edu.au co.jp ne.jp or.jp
co.nz com.ar com.mx com.pt com.es co.za com.cn com.tr co.in co.kr
github.io gitlab.io herokuapp.com azurewebsites.net cloudfront.net amazonaws.com blogspot.com
vercel.app netlify.app pages.dev web.app firebaseapp.com appspot.com onrender.com
""".split())
ROTULOS_GENERICOS = frozenset("com net org gov edu mil co ac or ne go nom ltd plc sch int".split())

_ROTULO = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_NUMERICO = re.compile(r"(0x[0-9a-f]*|[0-9]+)")
_URL = re.compile(r"(?P<esquema>[A-Za-z][A-Za-z0-9+.-]*)://(?P<autoridade>[^/?#]*)(?P<caminho>[^?#]*)"
                  r"(?:\?(?P<consulta>[^#]*))?(?:#.*)?", re.S)
_PCHAR = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*")
_CONSULTA = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*")


class ErroEscopo(ValueError):
    """Entrada recusada pelo validador (URL ambígua, item largo demais, etc.)."""


class ErroResolucao(LookupError):
    """O resolvedor não deu resposta utilizável."""


# --------------------------------------------------------------------------------------------- nomes e IPs

def _ip_canonico(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """IPv4 mapeado em IPv6 vira o IPv4 (conferido como IPv4 na inclusão e na exclusão)."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in ipaddress.ip_network("::/96") and int(ip) > 1:
            raise ErroEscopo("IPv4 compatível em IPv6 (::a.b.c.d, obsoleto) é recusado")
    return ip


def ler_ip(texto: str) -> ipaddress._BaseAddress:
    """IP escrito na forma canônica (IPv4 com 4 partes decimais sem zero à esquerda, ou IPv6 sem zona)."""
    if not texto.isascii() or "%" in texto:
        raise ErroEscopo(f"IP inválido ou com zona: {texto!r}")
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        raise ErroEscopo(f"IP em notação não canônica ou inválida: {texto!r}") from None
    return _ip_canonico(ip)


def ip_proibido(ip: ipaddress._BaseAddress) -> bool:
    return any(ip.version == r.version and ip in r for r in REDES_PROIBIDAS)


def ip_privado(ip_ou_rede) -> bool:
    if isinstance(ip_ou_rede, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return any(ip_ou_rede.version == r.version and ip_ou_rede.subnet_of(r) for r in REDES_PRIVADAS)
    return any(ip_ou_rede.version == r.version and ip_ou_rede in r for r in REDES_PRIVADAS)


def normalizar_nome(texto: str) -> str:
    """Nome de host → forma ASCII minúscula (IDNA/punycode), sem o ponto final. IPv4 → forma canônica.

    Recusa: vazio, dois pontos finais, rótulo inválido, e qualquer nome cujo último rótulo seja numérico e que não
    seja um IPv4 canônico (é assim que `2130706433`, `0x7f000001`, `0177.0.0.1` e `127.1` são barrados).
    """
    if not texto or len(texto) > 253 + 1:
        raise ErroEscopo("nome de host vazio ou longo demais")
    if "%" in texto or "@" in texto or "\\" in texto or any(c.isspace() for c in texto):
        raise ErroEscopo(f"caractere proibido no nome de host: {texto!r}")
    ascii_original = texto.isascii()
    if ascii_original:
        nome = texto.lower()
    else:
        try:
            nome = texto.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ErroEscopo(f"nome internacional inválido: {texto!r}") from None
    if nome.endswith(".."):
        raise ErroEscopo("nome terminado em mais de um ponto")
    ponto_final = nome.endswith(".")
    if ponto_final:
        nome = nome[:-1]
    rotulos = nome.split(".")
    if not nome or len(nome) > 253 or any(not _ROTULO.fullmatch(r) for r in rotulos):
        raise ErroEscopo(f"nome de host inválido: {texto!r}")
    if _NUMERICO.fullmatch(rotulos[-1]):
        if not ascii_original:
            raise ErroEscopo("IP escrito com caracteres não ASCII é recusado")
        if ponto_final:
            raise ErroEscopo("IP com ponto final é forma não canônica e é recusado")
        try:
            return str(ipaddress.IPv4Address(nome))
        except ValueError:
            raise ErroEscopo(f"IP em notação não canônica (decimal, octal, hexadecimal ou abreviada): {texto!r}") from None
    for r in rotulos:
        if r.startswith("xn--"):  # punycode precisa decodificar para não ASCII e voltar idêntico (ida e volta)
            try:
                u = r[4:].encode("ascii").decode("punycode")
                ok = not u.isascii() and u.encode("idna").decode("ascii").lower() == r
            except UnicodeError:
                ok = False
            if not ok:
                raise ErroEscopo(f"punycode inválido ou não canônico: {texto!r}")
    return nome


def _e_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------------------------- URL

@dataclass(frozen=True)
class UrlNormalizada:
    esquema: str
    host: str          # domínio ASCII minúsculo ou IP canônico (IPv4 mapeado já convertido)
    porta: int
    caminho: str       # começa com "/", sem "." nem "..", sem ponto/barra codificados
    consulta: str = ""

    @property
    def host_e_ip(self) -> bool:
        return _e_ip(self.host)

    @property
    def host_url(self) -> str:
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def cabecalho_host(self) -> str:
        return self.host_url if ESQUEMAS[self.esquema] == self.porta else f"{self.host_url}:{self.porta}"

    @property
    def alvo_requisicao(self) -> str:
        return self.caminho + (f"?{self.consulta}" if self.consulta else "")

    @property
    def ativo(self) -> str:
        return f"{self.host_url}:{self.porta}"

    def texto(self) -> str:
        return f"{self.esquema}://{self.host_url}:{self.porta}{self.alvo_requisicao}"

    def __str__(self) -> str:
        return self.texto()


def _validar_caminho(caminho: str) -> str:
    if not caminho:
        return "/"
    if not caminho.startswith("/"):
        raise ErroEscopo("caminho precisa começar com /")
    if not _PCHAR.fullmatch(caminho):
        raise ErroEscopo("caractere inválido ou % malformado no caminho")
    if re.search(r"%(2e|2f|5c)", caminho, re.I):
        raise ErroEscopo("ponto, barra ou barra invertida codificados no caminho são recusados")
    segmentos = caminho.split("/")[1:]
    if any(s in (".", "..") for s in segmentos):
        raise ErroEscopo("segmento . ou .. no caminho é recusado")
    if "//" in caminho:
        raise ErroEscopo("barra dupla no caminho é recusada")
    return caminho


def analisar_url(texto: str) -> UrlNormalizada:
    """Lê uma URL http(s) com regras estritas. Qualquer ambiguidade levanta ErroEscopo."""
    if isinstance(texto, UrlNormalizada):
        return texto
    if not isinstance(texto, str) or not texto:
        raise ErroEscopo("URL vazia")
    if len(texto) > MAX_URL:
        raise ErroEscopo("URL longa demais")
    if "\\" in texto:
        raise ErroEscopo("barra invertida na URL é recusada")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in texto):
        raise ErroEscopo("espaço ou caractere de controle na URL é recusado")
    m = _URL.fullmatch(texto)
    if not m:
        raise ErroEscopo("URL precisa ser absoluta: esquema://host/caminho")
    esquema = m["esquema"].lower()
    if esquema not in ESQUEMAS:
        raise ErroEscopo(f"esquema não permitido: {esquema!r} (só http e https)")
    autoridade = m["autoridade"]
    if not autoridade:
        raise ErroEscopo("URL sem host")
    if "@" in autoridade:
        raise ErroEscopo("usuário ou senha na URL (usuario@host) é recusado")
    porta_txt = None
    if autoridade.startswith("["):
        fim = autoridade.find("]")
        if fim < 0:
            raise ErroEscopo("IPv6 sem colchete de fechamento")
        host_txt, resto = autoridade[1:fim], autoridade[fim + 1:]
        if resto:
            if not resto.startswith(":"):
                raise ErroEscopo("texto depois do IPv6")
            porta_txt = resto[1:]
        if "%" in host_txt:
            raise ErroEscopo("IPv6 com zona (%) é recusado")
        try:
            ip6 = ipaddress.IPv6Address(host_txt)
        except ValueError:
            raise ErroEscopo(f"IPv6 inválido: {host_txt!r}") from None
        host = str(_ip_canonico(ip6))
    else:
        if autoridade.count(":") > 1:
            raise ErroEscopo("IPv6 precisa estar entre colchetes")
        host_txt, tem_porta, porta_txt = autoridade.partition(":")
        if not tem_porta:
            porta_txt = None
        host = normalizar_nome(host_txt)
    if porta_txt is not None:
        if not re.fullmatch(r"[0-9]{1,5}", porta_txt):
            raise ErroEscopo(f"porta inválida: {porta_txt!r}")
        porta = int(porta_txt)
        if not 1 <= porta <= 65535:
            raise ErroEscopo(f"porta fora de 1–65535: {porta}")
    else:
        porta = ESQUEMAS[esquema]
    caminho = _validar_caminho(m["caminho"])
    consulta = m["consulta"] or ""
    if consulta and not _CONSULTA.fullmatch(consulta):
        raise ErroEscopo("caractere inválido ou % malformado na consulta")
    return UrlNormalizada(esquema, host, porta, caminho, consulta)


def resolver_referencia(base: UrlNormalizada, referencia: str) -> UrlNormalizada:
    """Resolve um `Location` (absoluto ou relativo) contra a URL de origem e passa pelo analisador estrito."""
    if not isinstance(referencia, str) or not referencia:
        raise ErroEscopo("Location vazio")
    if "\\" in referencia or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in referencia):
        raise ErroEscopo("Location com barra invertida, espaço ou controle é recusado")
    return analisar_url(urljoin(base.texto(), referencia))


# --------------------------------------------------------------------------------------------- itens

@dataclass(frozen=True, order=True)
class ItemEscopo:
    efeito: str
    tipo: str
    valor: str


def _faixa_portas(texto: str) -> tuple[int, int]:
    m = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", texto.strip())
    if not m:
        raise ErroEscopo(f"porta ou faixa inválida: {texto!r}")
    a = int(m[1])
    b = int(m[2]) if m[2] else a
    if not (1 <= a <= b <= 65535):
        raise ErroEscopo(f"faixa de portas inválida: {texto!r}")
    return a, b


def _caminho_prefixo(caminho: str) -> str:
    return caminho.rstrip("/") or "/"


def criar_item(efeito: str, tipo: str, valor: str) -> ItemEscopo:
    """Valida e normaliza um item. Itens de inclusão largos demais são recusados."""
    if efeito not in EFEITOS:
        raise ErroEscopo(f"efeito inválido: {efeito!r}")
    if tipo not in TIPOS:
        raise ErroEscopo(f"tipo inválido: {tipo!r}")
    if not isinstance(valor, str) or not valor.strip():
        raise ErroEscopo("valor vazio")
    valor = valor.strip()
    incluir = efeito == "incluir"

    if tipo == "dominio":
        nome = normalizar_nome(valor)
        if _e_ip(nome):
            raise ErroEscopo("isto é um IP: use o tipo ip")
        return ItemEscopo(efeito, tipo, nome)

    if tipo == "curinga":
        if not valor.startswith("*.") or "*" in valor[2:]:
            raise ErroEscopo("curinga só na forma *.dominio (o * cobre só subdomínios)")
        base = normalizar_nome(valor[2:])
        if _e_ip(base):
            raise ErroEscopo("curinga sobre IP não existe")
        rotulos = base.split(".")
        if incluir:
            if len(rotulos) < 2:
                raise ErroEscopo(f"curinga largo demais: *.{base} cobre um domínio de topo inteiro")
            if base in SUFIXOS_PUBLICOS or (len(rotulos) == 2 and rotulos[0] in ROTULOS_GENERICOS):
                raise ErroEscopo(f"curinga largo demais: {base} é sufixo público (domínios de terceiros)")
        return ItemEscopo(efeito, tipo, f"*.{base}")

    if tipo == "ip":
        ip = ler_ip(valor)
        if incluir and ip_proibido(ip):
            raise ErroEscopo(f"endereço sempre proibido (link-local, multicast, reservado ou não especificado): {ip}")
        return ItemEscopo(efeito, tipo, str(ip))

    if tipo == "rede":
        if not valor.isascii() or "%" in valor:
            raise ErroEscopo("rede inválida")
        try:
            rede = ipaddress.ip_network(valor, strict=True)
        except ValueError:
            raise ErroEscopo(f"rede inválida (use a forma canônica, sem bits de host): {valor!r}") from None
        if incluir:
            if any(rede.version == p.version and rede.overlaps(p) for p in REDES_PROIBIDAS):
                raise ErroEscopo(f"rede toca faixa sempre proibida: {rede}")
            minimo = PREFIXO_MIN[(rede.version, ip_privado(rede))]
            if rede.prefixlen < minimo:
                tipo_rede = "privada" if ip_privado(rede) else "pública"
                raise ErroEscopo(f"rede {tipo_rede} larga demais: {rede} (mínimo /{minimo})")
        return ItemEscopo(efeito, tipo, str(rede))

    if tipo == "url":
        url = analisar_url(valor)
        if url.consulta:
            raise ErroEscopo("item url é prefixo de caminho: sem consulta (?)")
        return ItemEscopo(efeito, tipo, f"{url.esquema}://{url.host_url}:{url.porta}{_caminho_prefixo(url.caminho)}")

    if tipo == "pasta":
        pasta = normalizar_pasta(valor, existir=incluir)
        if incluir:
            motivo = _pasta_larga_demais(pasta)
            if motivo:
                raise ErroEscopo(motivo)
        return ItemEscopo(efeito, tipo, str(pasta))

    # porta
    a, b = _faixa_portas(valor)
    if incluir and b - a + 1 > MAX_PORTAS_POR_FAIXA:
        raise ErroEscopo(f"faixa de portas larga demais: {a}-{b} (máximo {MAX_PORTAS_POR_FAIXA} portas)")
    return ItemEscopo(efeito, tipo, f"{a}" if a == b else f"{a}-{b}")


# --------------------------------------------------------------------------------------------- pasta local

REDE = "pasta de rede não: só pasta deste computador, com letra de unidade (ex.: C:\\projetos\\app)"
ABSOLUTO = "pasta: use o caminho absoluto (ex.: C:\\projetos\\app ou /srv/projetos/app)"
_SEPARADORES = "\\/"
_REPARSE_JUNCAO = 0xA0000003      # IO_REPARSE_TAG_MOUNT_POINT
_REPARSE_SUBSTITUTO = 0x20000000  # bit "name surrogate": a marca aponta para outro lugar
_SALTOS = 40


def _forma_local(texto: str) -> None:
    """Só o texto, sem tocar o disco. No Windows, só letra de unidade + raiz (C:\\...): \\\\servidor, //servidor,
    /\\servidor, \\/servidor, \\\\?\\ e \\\\.\\ caem aqui ANTES de qualquer abertura (abrir já seria SMB, com o hash
    NTLM do usuário)."""
    if len(texto) >= 2 and texto[0] in _SEPARADORES and texto[1] in _SEPARADORES:
        raise ErroEscopo(REDE)
    if os.name != "nt":
        if not texto.startswith("/"):
            raise ErroEscopo(ABSOLUTO)
        return
    p = PureWindowsPath(texto)
    if not p.drive:
        raise ErroEscopo(ABSOLUTO)
    if not re.fullmatch(r"[A-Za-z]:", p.drive):
        raise ErroEscopo(REDE)
    if not p.root:
        raise ErroEscopo(ABSOLUTO)
    if ":" in texto[2:]:
        raise ErroEscopo("pasta: ':' só depois da letra da unidade")


def _unidade_local(unidade: str, _fundo: int = 0) -> None:
    """A letra é de disco deste computador? Pergunta ao Windows pela tabela de unidades, sem abrir nada nela."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        tipo = k.GetDriveTypeW(unidade + "\\")
        buf = ctypes.create_unicode_buffer(1024)
        n = k.QueryDosDeviceW(unidade, buf, 1024)
    except (AttributeError, OSError):
        raise ErroEscopo("não deu para conferir a unidade: trata como rede") from None
    if tipo == 1:  # DRIVE_NO_ROOT_DIR
        raise ErroEscopo("a pasta não existe")
    if tipo not in (2, 3, 5, 6):  # removível, fixo, CD, RAM; 4 = DRIVE_REMOTE
        raise ErroEscopo(REDE)
    destino = buf.value if n else ""
    baixo = destino.lower()
    if any(m in baixo for m in ("\\device\\mup", "lanmanredirector", "webdav", "rdpdr", "\\unc\\")):
        raise ErroEscopo(REDE)
    if destino.startswith("\\??\\"):  # subst: a letra aponta para uma pasta de outra unidade
        resto = destino[4:]
        if _fundo >= 4 or not re.match(r"[A-Za-z]:\\", resto):
            raise ErroEscopo(REDE)
        _unidade_local(resto[:2], _fundo + 1)


def _e_ligacao(st) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    marca = getattr(st, "st_reparse_tag", 0) or 0
    if marca == _REPARSE_JUNCAO:
        return True
    if marca & _REPARSE_SUBSTITUTO:
        raise ErroEscopo("ligação de tipo desconhecido no caminho: não dá para conferir o destino")
    return False


def _alvo_local(alvo: str, pasta_da_ligacao: Path) -> str:
    """Destino de uma ligação, absoluto e local; rede ou volume sem letra viram erro. Nada é aberto aqui."""
    if os.name == "nt":
        for prefixo in ("\\\\?\\", "\\??\\"):
            if alvo.startswith(prefixo):
                resto = alvo[len(prefixo):]
                if not re.match(r"[A-Za-z]:\\", resto):
                    raise ErroEscopo(REDE if resto[:4].upper() == "UNC\\" else
                                     "ligação para volume sem letra: não dá para conferir o destino")
                alvo = resto
                break
        if len(alvo) >= 2 and alvo[0] in _SEPARADORES and alvo[1] in _SEPARADORES:
            raise ErroEscopo(REDE)
        p = PureWindowsPath(alvo)
        if p.drive and not p.root:
            raise ErroEscopo("ligação relativa à unidade: não dá para conferir o destino")
        if not p.drive:
            alvo = (pasta_da_ligacao.drive + alvo) if p.root else os.path.join(str(pasta_da_ligacao), alvo)
        alvo = os.path.normpath(alvo)
        _forma_local(alvo)
        _unidade_local(PureWindowsPath(alvo).drive)
        return alvo
    if alvo.startswith("//"):
        raise ErroEscopo(REDE)
    return alvo if alvo.startswith("/") else os.path.join(str(pasta_da_ligacao), alvo)


def _conferir_caminho(texto: str, *, lstat=os.lstat, readlink=os.readlink) -> None:
    """Percorre o caminho pedaço por pedaço SEM seguir ligações (lstat + readlink). Se alguma ligação ou junção
    apontar para a rede, para antes do resolve(), que abriria o destino."""
    base = Path(texto)
    atual, pendentes, saltos = Path(base.anchor), list(base.parts[1:]), 0
    while pendentes:
        nome = pendentes.pop(0)
        if nome in ("", "."):
            continue
        if nome == "..":
            atual = atual.parent
            continue
        proximo = atual / nome
        try:
            st = lstat(str(proximo))
        except (FileNotFoundError, NotADirectoryError):
            return  # o resto não existe: não há ligação para seguir (o resolve dirá "não existe")
        except OSError as e:
            raise ErroEscopo(f"pasta ilegível: {type(e).__name__}") from None
        if not _e_ligacao(st):
            atual = proximo
            continue
        saltos += 1
        if saltos > _SALTOS:
            raise ErroEscopo("ligações demais no caminho (laço?)")
        try:
            alvo = readlink(str(proximo))
        except (OSError, ValueError):
            raise ErroEscopo("ligação ilegível no caminho") from None
        novo = Path(_alvo_local(alvo, atual))
        atual, pendentes = Path(novo.anchor), list(novo.parts[1:]) + pendentes


def _previa_textual(texto) -> str:
    """Validação e normalização só no texto (sem disco). No Windows o próprio sistema tira o '..' pelo texto."""
    if not isinstance(texto, str) or not texto.strip() or "\x00" in texto or len(texto) > 1024:
        raise ErroEscopo("pasta inválida")
    texto = texto.strip()
    _forma_local(texto)
    return os.path.normpath(texto) if os.name == "nt" else texto


def normalizar_pasta(texto: str, *, existir: bool = True) -> Path:
    """Caminho absoluto, normalizado e com ligações simbólicas resolvidas (a decisão vale para o lugar de verdade).
    Pasta de rede nunca: o núcleo não faz tráfego para fora da máquina. A ordem importa: texto, unidade, ligações
    (sem abrir), e só então o resolve()."""
    texto = _previa_textual(texto)
    if os.name == "nt":
        _unidade_local(PureWindowsPath(texto).drive)
    _conferir_caminho(texto)
    try:
        pasta = Path(texto).resolve(strict=existir)
    except FileNotFoundError:
        raise ErroEscopo("a pasta não existe") from None
    except (OSError, RuntimeError) as e:
        raise ErroEscopo(f"pasta ilegível: {type(e).__name__}") from None
    _forma_local(str(pasta))  # segunda guarda: o lugar de verdade também tem de ser C:\... (ou /...)
    if existir and not pasta.is_dir():
        raise ErroEscopo("isto não é pasta")
    return pasta


def _chave(p: Path) -> str:
    return os.path.normcase(str(p))


def _dentro(p: Path, base: Path) -> bool:
    """p é base ou fica dentro de base (no Windows, sem diferença de maiúsculas)."""
    a, b = _chave(p), _chave(base)
    return a == b or a.startswith(b.rstrip("\\/") + os.sep)


def _pastas_do_sistema() -> list[Path]:
    if os.name == "nt":
        nomes = [os.environ.get(v) for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")]
        return [Path(n) for n in nomes if n]
    return [Path(n) for n in ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
                              "/var", "/root", "/opt")]


def _pasta_larga_demais(pasta: Path) -> str | None:
    """Inclusão: nem a raiz do disco, nem a pasta do usuário (ou as de cima), nem pasta do sistema."""
    if pasta.parent == pasta:
        return f"pasta larga demais: {pasta} é a raiz do disco"
    casa = Path.home().resolve()
    if _dentro(casa, pasta):
        return f"pasta larga demais: {pasta} contém a pasta inteira do usuário; escolha a pasta do projeto"
    for sistema in _pastas_do_sistema():
        try:
            sistema = sistema.resolve()
        except OSError:
            continue
        if _dentro(pasta, sistema) or _dentro(sistema, pasta):
            return f"pasta do sistema não: {pasta}"
    return None


# --------------------------------------------------------------------------------------------- decisão

@dataclass(frozen=True)
class Decisao:
    permitido: bool
    motivo: str
    alvo: str
    url: UrlNormalizada | None = None
    ips: tuple[str, ...] = ()
    escopo_hash: str = ""

    @property
    def ip_conexao(self) -> str:
        if not self.permitido or not self.ips:
            raise ErroEscopo("decisão sem permissão não tem IP de conexão")
        return self.ips[0]

    def como_dict(self) -> dict:
        return {"permitido": self.permitido, "motivo": self.motivo, "alvo": self.alvo,
                "url": self.url.texto() if self.url else None, "ips": list(self.ips), "escopo_hash": self.escopo_hash}


def _casa_dominio(host: str, item: ItemEscopo) -> bool:
    if item.tipo == "dominio":
        return host == item.valor
    base = item.valor[2:]
    return host.endswith("." + base)


def _caminho_para_exclusao(caminho: str) -> str:
    """Forma do caminho usada só para casar EXCLUSÃO. Tira o parâmetro de segmento (`/admin;x=1` → `/admin`), que
    muitos servidores ignoram ao rotear: sem isso, `;` passava por cima de uma exclusão."""
    return "/".join(seg.split(";", 1)[0] for seg in unquote(caminho).lower().split("/"))


def _casa_prefixo(caminho: str, prefixo: str) -> bool:
    return prefixo == "/" or caminho == prefixo or caminho.startswith(prefixo + "/")


class Escopo:
    """Allowlist com exclusões. Imutável depois de criado; `hash` identifica o conjunto de itens."""

    def __init__(self, itens: Iterable[ItemEscopo] = ()):
        self.itens = tuple(sorted(set(itens)))
        self._urls_incluidas = [analisar_url(i.valor) for i in self.itens if i.efeito == "incluir" and i.tipo == "url"]
        self._urls_excluidas = [analisar_url(i.valor) for i in self.itens if i.efeito == "excluir" and i.tipo == "url"]

    @classmethod
    def de_lista(cls, pares: Iterable[tuple[str, str, str]]) -> "Escopo":
        return cls(criar_item(e, t, v) for e, t, v in pares)

    def _de(self, efeito: str, *tipos: str) -> list[ItemEscopo]:
        return [i for i in self.itens if i.efeito == efeito and i.tipo in tipos]

    @property
    def hash(self) -> str:
        canon = json.dumps([[i.efeito, i.tipo, i.valor] for i in self.itens], separators=(",", ":"))
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    # ---- dimensões
    def _ip_ok(self, ip_txt: str) -> str | None:
        """None se o IP passa; senão, o motivo do bloqueio."""
        try:
            ip = ler_ip(ip_txt)
        except ErroEscopo as e:
            return f"resolução devolveu IP inválido: {e}"
        if ip_proibido(ip):
            return f"IP sempre proibido: {ip}"
        for i in self._de("excluir", "ip", "rede"):
            if (i.tipo == "ip" and ipaddress.ip_address(i.valor) == ip) or \
               (i.tipo == "rede" and ip.version == ipaddress.ip_network(i.valor).version and ip in ipaddress.ip_network(i.valor)):
                return f"IP excluído do escopo: {ip} (item {i.valor})"
        for i in self._de("incluir", "ip", "rede"):
            if (i.tipo == "ip" and ipaddress.ip_address(i.valor) == ip) or \
               (i.tipo == "rede" and ip.version == ipaddress.ip_network(i.valor).version and ip in ipaddress.ip_network(i.valor)):
                return None
        return f"IP fora do escopo: {ip}"

    def _porta_ok(self, porta: int) -> str | None:
        for i in self._de("excluir", "porta"):
            a, b = _faixa_portas(i.valor)
            if a <= porta <= b:
                return f"porta excluída do escopo: {porta}"
        for i in self._de("incluir", "porta"):
            a, b = _faixa_portas(i.valor)
            if a <= porta <= b:
                return None
        return f"porta fora do escopo: {porta}"

    @staticmethod
    def _ips_de(host: str, host_e_ip: bool, resolvedor: Resolvedor) -> set[str]:
        """IPs de um host (nome ou IP literal). Levanta ErroEscopo/ErroResolucao se não der para saber."""
        if host_e_ip:
            return {str(ler_ip(host))}
        respostas = list(resolvedor(host))
        if not respostas:
            raise ErroResolucao("resolução de nome sem resposta")
        return {str(ler_ip(str(r))) for r in respostas}

    def _url_ok(self, url: UrlNormalizada, ips_alvo: set[str], resolvedor: Resolvedor) -> str | None:
        caminho_exc = _caminho_para_exclusao(url.caminho)
        for e in self._urls_excluidas:  # exclusão de URL vale para qualquer esquema e porta do mesmo host
            if not _casa_prefixo(caminho_exc, _caminho_para_exclusao(e.caminho)):
                continue
            if e.host == url.host:
                return f"URL excluída do escopo: {e.texto()}"
            # o mesmo servidor por outro nome (ou pelo IP): a exclusão também vale
            try:
                ips_excluidos = self._ips_de(e.host, e.host_e_ip, resolvedor)
            except Exception:
                return (f"não deu para conferir a exclusão {e.texto()} (o nome não resolve): na dúvida, bloqueado. "
                        "Exclua também a URL pelo IP")
            if ips_excluidos & ips_alvo:
                return f"URL excluída do escopo: {e.texto()} (mesmo IP por outro nome)"
        if not self._urls_incluidas:
            return None
        for i in self._urls_incluidas:
            if (i.esquema, i.host, i.porta) == (url.esquema, url.host, url.porta) and _casa_prefixo(url.caminho, i.caminho):
                return None
        return "URL fora dos prefixos de URL do escopo"

    def _ip_de_nome_excluido(self, ips_alvo: set[str], resolvedor: Resolvedor) -> str | None:
        """Alvo escrito como IP não pode passar por cima de uma exclusão de domínio que aponta para esse IP."""
        for i in self._de("excluir", "dominio", "curinga"):
            if i.tipo == "curinga":
                return (f"há exclusão curinga ({i.valor}) e o alvo é um IP: não dá para saber se o IP é de um nome "
                        "excluído. Use o nome no alvo, ou exclua também o IP ou a rede")
            try:
                ips_excluidos = self._ips_de(i.valor, False, resolvedor)
            except Exception:
                return (f"não deu para conferir a exclusão {i.valor} (o nome não resolve) e o alvo é um IP: na dúvida, "
                        "bloqueado. Exclua também o IP ou a rede")
            if ips_excluidos & ips_alvo:
                return f"IP de domínio excluído do escopo: {i.valor}"
        return None

    def _nome_ok(self, host: str) -> str | None:
        for i in self._de("excluir", "dominio", "curinga"):
            if _casa_dominio(host, i):
                return f"domínio excluído do escopo: {host} (item {i.valor})"
        for i in self._de("incluir", "dominio", "curinga"):
            if _casa_dominio(host, i):
                return None
        return f"domínio fora do escopo: {host}"

    # ---- decisão
    def verificar_pasta(self, alvo) -> Decisao:
        """Pasta local para análise de código. Permitida só se estiver dentro de uma pasta incluída, fora de toda
        exclusão, e sem pasta excluída DENTRO dela (a ferramenta leria a pasta inteira)."""
        texto = str(alvo)[:1024] if alvo is not None else ""
        fora = "pasta fora do escopo (nenhuma pasta incluída a contém)"
        incluidas = [Path(i.valor) for i in self._de("incluir", "pasta")]
        try:  # primeiro só o texto: fora do escopo não se abre nada (nem se diz se existe)
            previa = Path(_previa_textual(texto))
        except ErroEscopo as e:
            return Decisao(False, str(e), texto, escopo_hash=self.hash)
        if not any(_dentro(previa, base) for base in incluidas):
            return Decisao(False, fora, texto, escopo_hash=self.hash)
        try:
            pasta = normalizar_pasta(texto, existir=True)
        except ErroEscopo as e:
            return Decisao(False, str(e), texto, escopo_hash=self.hash)
        if not any(_dentro(pasta, base) for base in incluidas):  # uma ligação lá dentro levou para fora
            return Decisao(False, fora, str(pasta), escopo_hash=self.hash)
        for i in self._de("excluir", "pasta"):
            excluida = Path(i.valor)
            if _dentro(pasta, excluida):
                return Decisao(False, f"pasta excluída do escopo: {i.valor}", str(pasta), escopo_hash=self.hash)
            if _dentro(excluida, pasta):
                return Decisao(False, f"a pasta contém uma pasta excluída ({i.valor}): escolha uma subpasta",
                               str(pasta), escopo_hash=self.hash)
        return Decisao(True, "pasta dentro do escopo", str(pasta), escopo_hash=self.hash)

    def verificar_url(self, alvo, resolvedor: Resolvedor) -> Decisao:
        """Decide se `alvo` pode receber uma requisição. Nunca levanta: erro vira bloqueio com motivo."""
        bruto = alvo.texto() if isinstance(alvo, UrlNormalizada) else str(alvo)

        def bloqueio(motivo: str, url: UrlNormalizada | None = None) -> Decisao:
            return Decisao(False, motivo, bruto, url, (), self.hash)

        try:
            url = analisar_url(alvo)
        except ErroEscopo as e:
            return bloqueio(f"URL recusada: {e}")
        if not self.itens:
            return bloqueio("escopo vazio", url)
        motivo = self._porta_ok(url.porta)
        if motivo:
            return bloqueio(motivo, url)
        if url.host_e_ip:
            motivo = self._ip_ok(url.host)
            if motivo:
                return bloqueio(motivo, url)
            ips_alvo = {str(ler_ip(url.host))}
            motivo = self._url_ok(url, ips_alvo, resolvedor) or self._ip_de_nome_excluido(ips_alvo, resolvedor)
            if motivo:
                return bloqueio(motivo, url)
            return Decisao(True, "dentro do escopo", bruto, url, (url.host,), self.hash)
        motivo = self._nome_ok(url.host)
        if motivo:
            return bloqueio(motivo, url)
        try:
            respostas = list(resolvedor(url.host))
        except Exception as e:  # resolvedor falhou: bloqueia
            return bloqueio(f"resolução de nome falhou: {e}", url)
        if not respostas:
            return bloqueio("resolução de nome sem resposta", url)
        ips: list[str] = []
        for r in respostas:
            motivo = self._ip_ok(str(r))
            if motivo:
                return bloqueio(f"{url.host} resolve para fora do escopo — {motivo}", url)
            ip = str(ler_ip(str(r)))
            if ip not in ips:
                ips.append(ip)
        motivo = self._url_ok(url, set(ips), resolvedor)
        if motivo:
            return bloqueio(motivo, url)
        return Decisao(True, "dentro do escopo", bruto, url, tuple(ips), self.hash)


class ResolvedorSoLocal:
    """Resolvedor padrão da Etapa 1: nada de DNS para fora da máquina.

    Aceita só `localhost` (→ 127.0.0.1). Qualquer outro nome levanta ErroResolucao, então só alvo escrito como IP
    ou `localhost` passa. IP literal nem chega aqui (o validador não resolve IP).
    """

    def __call__(self, host: str) -> list[str]:
        if host == "localhost":
            return ["127.0.0.1"]
        raise ErroResolucao("resolução de DNS externa desligada nesta etapa (só localhost)")
