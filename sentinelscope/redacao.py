"""Redação de segredos e dados pessoais antes de gravar auditoria, evidência ou resumo.

O que é redigido:
- cabeçalhos de credencial (Authorization, Cookie, Set-Cookie, chaves de API): o NOME do cookie e os atributos
  ficam (são o que a checagem passiva avalia); o VALOR some;
- parâmetros com nome de segredo (`senha=`, `token=`, `api_key=`...) em URL, corpo ou texto;
- tokens com forma conhecida: JWT, `Bearer`/`Basic`, chave de acesso no formato AKIA..., bloco de chave privada,
  prefixos de token de serviços conhecidos;
- chave entre aspas (`"password": "x"`), célula de tabela de página de depuração e `<input>` de senha;
- dados pessoais desnecessários: e-mail e CPF.

A redação é conservadora: na dúvida, some. O texto redigido nunca é "desredigido".
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote

MARCA = "[REDIGIDO]"

CABECALHOS_CREDENCIAL = frozenset({
    "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "x-amz-security-token", "x-goog-api-key"})

_PALAVRAS = r"senha|password|passwd|pass|pwd|secret|segredo|token|api[_-]?key|apikey|access[_-]?key|chave|session|" \
            r"sessao|sessionid|jwt|credencial|credential|auth|private[_-]?key|signature"
_NOME_SENSIVEL = rf"(?:[a-z0-9]+[_\-.])*(?:{_PALAVRAS})(?:[_\-.][a-z0-9]+)*"
_VALOR = r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s&;,<>\"']+"
_CHAVE_SENSIVEL = re.compile(rf"(?i)^(?:.*[_\-.])?(?:{_PALAVRAS})(?:[_\-.].*)?$")

_PADROES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     "[CHAVE PRIVADA REDIGIDA]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"), "[JWT REDIGIDO]"),
    (re.compile(r"(?i)\b(bearer|basic|token)(\s+)[A-Za-z0-9._~+/=-]{6,}"), rf"\1\2{MARCA}"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[CHAVE DE ACESSO REDIGIDA]"),
    # prefixos de token conhecidos (GitHub, Stripe, Slack, Google, chaves "sk-")
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|"
                r"xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9_\-]{20,})"), "[TOKEN REDIGIDO]"),
    # chave = valor, com a chave nua ou entre aspas ("password": "x", 'secret': 'x', DB_PASS=x)
    (re.compile(rf"(?i)([\"']?)\b({_NOME_SENSIVEL})\1(\s*[=:]\s*)({_VALOR})"), rf"\1\2\1\3{MARCA}"),
    # tabela de página de depuração: <td>SECRET_KEY</td><td>valor</td>
    (re.compile(rf"(?is)(<t[dh][^>]*>\s*{_NOME_SENSIVEL}\s*</t[dh]>\s*<t[dh][^>]*>)(.{{0,4000}}?)(</t[dh]>)"),
     rf"\1{MARCA}\3"),
    # campo de formulário: <input name="password" value="x">
    (re.compile(rf"(?is)(<input\b[^>]*\bname\s*=\s*[\"']?{_NOME_SENSIVEL}[\"']?[^>]*?\bvalue\s*=\s*)({_VALOR})"),
     rf"\1{MARCA}"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), "[E-MAIL REDIGIDO]"),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF REDIGIDO]"),
]


def redigir_texto(texto: str) -> str:
    if not isinstance(texto, str):
        texto = str(texto)
    for padrao, troca in _PADROES:
        texto = padrao.sub(troca, texto)
    return texto


def _redigir_set_cookie(valor: str) -> str:
    partes = valor.split(";")
    nome, igual, _ = partes[0].partition("=")
    primeiro = f"{nome.strip()}={MARCA}" if igual else MARCA
    return "; ".join([primeiro] + [redigir_texto(p.strip()) for p in partes[1:]])


def _redigir_cookie(valor: str) -> str:
    pares = []
    for p in valor.split(";"):
        nome, igual, _ = p.strip().partition("=")
        pares.append(f"{nome}={MARCA}" if igual else MARCA)
    return "; ".join(pares)


def redigir_cabecalho(nome: str, valor: str) -> str:
    baixo = nome.lower()
    if baixo == "set-cookie":
        return _redigir_set_cookie(valor)
    if baixo == "cookie":
        return _redigir_cookie(valor)
    if baixo in CABECALHOS_CREDENCIAL or _CHAVE_SENSIVEL.match(baixo):
        esquema = valor.split(" ", 1)[0] if " " in valor.strip() else ""
        return f"{esquema} {MARCA}".strip()
    return redigir_texto(valor)


def redigir_cabecalhos(cabecalhos) -> list[tuple[str, str]]:
    itens = cabecalhos.items() if hasattr(cabecalhos, "items") else cabecalhos
    return [(n, redigir_cabecalho(n, v)) for n, v in itens]


def redigir_url(url: str) -> str:
    """Redige valores de parâmetros com nome sensível e qualquer token reconhecível no resto da URL."""
    base, interrog, consulta = url.partition("?")
    if not interrog:
        return redigir_texto(url)
    consulta, cerquilha, frag = consulta.partition("#")
    pares = []
    for chave, valor in parse_qsl(consulta, keep_blank_values=True):
        valor = MARCA if _CHAVE_SENSIVEL.match(chave) else redigir_texto(valor)
        pares.append(f"{quote(chave, safe='')}={valor if valor == MARCA else quote(valor, safe='')}")
    return redigir_texto(base) + "?" + "&".join(pares)


def chave_sensivel(nome: str) -> bool:
    return bool(_CHAVE_SENSIVEL.match(nome))


def redigir_obj(obj):
    """Redige recursivamente dicionários e listas (chave com nome de segredo → valor some)."""
    if isinstance(obj, dict):
        return {k: (MARCA if isinstance(k, str) and chave_sensivel(k) and obj[k] not in (None, "") else redigir_obj(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redigir_obj(v) for v in obj]
    if isinstance(obj, str):
        return redigir_texto(obj)
    return obj
