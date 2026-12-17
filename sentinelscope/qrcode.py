"""Cópia de `kit_seguranca/qrcode.py` (kit-seguranca 0.5.0, MIT, do mesmo autor): o SentinelScope não depende do kit.

QR code em Python puro (ISO/IEC 18004), sem dependência, no que o segundo fator precisa.

- Modo BYTE, correção de erro L ou M, versões 1 a 10 (até 213 bytes em M; o endereço `otpauth://` tem ~120).
- Segue a organização da implementação de referência de Project Nayuki: blocos de Reed-Solomon em GF(256), padrões
  fixos, ziguezague dos dados, as 8 máscaras com a pontuação de penalidade da norma e os bits de formato e versão com
  BCH.
- Conferida módulo a módulo contra a biblioteca `segno` em 560 combinações (versões 1–10, níveis L/M, 8 máscaras). Há uma
  ressalva documentada: a `segno` escreve um byte zero a mais quando os dados já fecham no byte; a norma (7.4.10) só
  manda completar quando não fecham, e os leitores aceitam as duas.
- Versão escolhida à mão que não comporta o texto é RECUSADA (antes, o texto era cortado em silêncio e o QR saía
  ilegível; achado na revisão).
- Saída: a matriz de booleanos ou um SVG em `data:` (preto no branco, com a margem clara de 4 módulos), que uma página
  com CSP restrita aceita como imagem.

**Trade-off reconhecido:** em produção, o padrão é a biblioteca mantida (ex.: `segno`). Esta existe para não acrescentar
dependência à cadeia de suprimentos. O risco é limitado: o QR leva o `otpauth://`, que a tela também mostra em texto,
então um defeito faz o celular não ler, e nada vaza. A parte sensível do 2º fator (o TOTP) é HMAC da biblioteca padrão.
"""
from __future__ import annotations

import base64

# por versão (índice 0 sem uso): códigos de correção por bloco e número de blocos — ISO 18004, tabela 9
_ECC_POR_BLOCO = {"L": (0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18), "M": (0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)}
_BLOCOS = {"L": (0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4), "M": (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)}
_FORMATO_NIVEL = {"L": 1, "M": 0}
_ALINHAMENTO = (None, (), (6, 18), (6, 22), (6, 26), (6, 30), (6, 34), (6, 22, 38), (6, 24, 42), (6, 26, 46), (6, 28, 50))
VERSAO_MAX = 10


# ------------------------------------------------------------------ Reed-Solomon em GF(256), polinômio 0x11D
def _mult(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _divisor(grau: int) -> list[int]:
    r = [0] * (grau - 1) + [1]
    raiz = 1
    for _ in range(grau):
        for j in range(grau):
            r[j] = _mult(r[j], raiz)
            if j + 1 < grau:
                r[j] ^= r[j + 1]
        raiz = _mult(raiz, 0x02)
    return r


def _resto(dados: list[int], divisor: list[int]) -> list[int]:
    r = [0] * len(divisor)
    for b in dados:
        fator = b ^ r.pop(0)
        r.append(0)
        for i, coef in enumerate(divisor):
            r[i] ^= _mult(coef, fator)
    return r


# ------------------------------------------------------------------ capacidade
def _modulos_de_dados(v: int) -> int:
    r = (16 * v + 128) * v + 64
    if v >= 2:
        n = v // 7 + 2
        r -= (25 * n - 10) * n - 55
        if v >= 7:
            r -= 36
    return r


def _codewords_de_dados(v: int, nivel: str) -> int:
    return _modulos_de_dados(v) // 8 - _ECC_POR_BLOCO[nivel][v] * _BLOCOS[nivel][v]


def _bits_contagem(v: int) -> int:
    return 8 if v <= 9 else 16


# ------------------------------------------------------------------ a matriz
class _Matriz:
    def __init__(self, versao: int):
        self.v = versao
        self.n = 17 + 4 * versao
        self.m = [[False] * self.n for _ in range(self.n)]
        self.fixo = [[False] * self.n for _ in range(self.n)]

    def fixar(self, x: int, y: int, escuro: bool) -> None:
        self.m[y][x] = escuro
        self.fixo[y][x] = True

    def padroes(self) -> None:
        n = self.n
        for i in range(n):                                  # temporização
            self.fixar(6, i, i % 2 == 0)
            self.fixar(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):     # localizadores (com a margem clara)
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < n and 0 <= y < n:
                        self.fixar(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _ALINHAMENTO[self.v]
        for i, cy in enumerate(pos):                        # alinhamento
            for j, cx in enumerate(pos):
                if (i == 0 and j == 0) or (i == 0 and j == len(pos) - 1) or (i == len(pos) - 1 and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.fixar(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
        self.formato("M", 0)                                # reserva (refeito com a máscara escolhida)
        self.versao()

    def formato(self, nivel: str, mascara: int) -> None:
        dados = _FORMATO_NIVEL[nivel] << 3 | mascara
        r = dados
        for _ in range(10):
            r = (r << 1) ^ ((r >> 9) * 0x537)
        bits = (dados << 10 | r) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1  # noqa: E731
        n = self.n
        for i in range(6):
            self.fixar(8, i, bit(i))
        self.fixar(8, 7, bit(6))
        self.fixar(8, 8, bit(7))
        self.fixar(7, 8, bit(8))
        for i in range(9, 15):
            self.fixar(14 - i, 8, bit(i))
        for i in range(8):
            self.fixar(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.fixar(8, n - 15 + i, bit(i))
        self.fixar(8, n - 8, True)                          # o módulo escuro fixo

    def versao(self) -> None:
        if self.v < 7:
            return
        r = self.v
        for _ in range(12):
            r = (r << 1) ^ ((r >> 11) * 0x1F25)
        bits = self.v << 12 | r
        for i in range(18):
            escuro = (bits >> i) & 1 == 1
            a, b = self.n - 11 + i % 3, i // 3
            self.fixar(a, b, escuro)
            self.fixar(b, a, escuro)

    def dados(self, codewords: list[int]) -> None:
        n, i, direita = self.n, 0, self.n - 1
        while direita >= 1:
            if direita == 6:
                direita = 5
            for vert in range(n):
                for j in range(2):
                    x = direita - j
                    subindo = ((direita + 1) & 2) == 0
                    y = n - 1 - vert if subindo else vert
                    if not self.fixo[y][x] and i < len(codewords) * 8:
                        self.m[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            direita -= 2

    def mascarar(self, k: int) -> None:
        for y in range(self.n):
            for x in range(self.n):
                if self.fixo[y][x]:
                    continue
                inverte = (
                    (x + y) % 2 == 0, y % 2 == 0, x % 3 == 0, (x + y) % 3 == 0, (x // 3 + y // 2) % 2 == 0,
                    x * y % 2 + x * y % 3 == 0, (x * y % 2 + x * y % 3) % 2 == 0, ((x + y) % 2 + x * y % 3) % 2 == 0,
                )[k]
                if inverte:
                    self.m[y][x] = not self.m[y][x]

    def penalidade(self) -> int:
        n, m, p = self.n, self.m, 0
        linhas = [m[y] for y in range(n)] + [[m[y][x] for y in range(n)] for x in range(n)]
        padrao = "10111010000"
        for ln in linhas:
            corrida, cor = 0, None
            for c in ln:                                     # N1: 5+ iguais seguidos
                if c == cor:
                    corrida += 1
                else:
                    if corrida >= 5:
                        p += 3 + corrida - 5
                    corrida, cor = 1, c
            if corrida >= 5:
                p += 3 + corrida - 5
            s = "".join("1" if c else "0" for c in ln)       # N3: parecido com o localizador
            p += 40 * (s.count(padrao) + s.count(padrao[::-1]))
        for y in range(n - 1):                               # N2: blocos 2×2 da mesma cor
            for x in range(n - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        escuros = sum(sum(ln) for ln in m)                   # N4: equilíbrio entre claro e escuro
        p += 10 * (abs(escuros * 20 - n * n * 10) // (n * n))
        return p


def _codewords(dados: bytes, v: int, nivel: str) -> list[int]:
    capacidade = _codewords_de_dados(v, nivel) * 8
    bits: list[int] = []

    def por(valor: int, quantos: int) -> None:
        bits.extend((valor >> i) & 1 for i in reversed(range(quantos)))

    por(0b0100, 4)                                           # modo byte
    por(len(dados), _bits_contagem(v))
    for b in dados:
        por(b, 8)
    por(0, min(4, capacidade - len(bits)))                   # terminador
    por(0, (-len(bits)) % 8)
    cw = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    enchimento = (0xEC, 0x11)
    while len(cw) < capacidade // 8:
        cw.append(enchimento[(len(cw) - len(bits) // 8) % 2])
    # blocos de Reed-Solomon e o entrelaçamento
    nblocos, ecc = _BLOCOS[nivel][v], _ECC_POR_BLOCO[nivel][v]
    brutos = _modulos_de_dados(v) // 8
    curtos, tam_curto = nblocos - brutos % nblocos, brutos // nblocos
    div, blocos, k = _divisor(ecc), [], 0
    for i in range(nblocos):
        dado = cw[k:k + tam_curto - ecc + (0 if i < curtos else 1)]
        k += len(dado)
        corr = _resto(dado, div)
        if i < curtos:
            dado = dado + [0]
        blocos.append(dado + corr)
    saida = []
    for i in range(len(blocos[0])):
        for j, bl in enumerate(blocos):
            if i != tam_curto - ecc or j >= curtos:
                saida.append(bl[i])
    return saida


def matriz(texto: str, nivel: str = "M", versao: int | None = None, mascara: int | None = None) -> list[list[bool]]:
    """A matriz do QR (True = escuro), sem a margem. Versão: a menor que cabe; máscara: a de menor penalidade."""
    if nivel not in _ECC_POR_BLOCO:
        raise ValueError("nível de correção: 'L' ou 'M'")
    dados = texto.encode("utf-8")
    cabe = lambda v: 4 + _bits_contagem(v) + 8 * len(dados) <= _codewords_de_dados(v, nivel) * 8  # noqa: E731
    if versao is None:
        for v in range(1, VERSAO_MAX + 1):
            if cabe(v):
                versao = v
                break
        else:
            raise ValueError(f"texto grande demais para o QR (até a versão {VERSAO_MAX})")
    elif not (1 <= versao <= VERSAO_MAX and cabe(versao)):
        raise ValueError(f"o texto não cabe na versão {versao} com correção {nivel}")
    cw = _codewords(dados, versao, nivel)
    base = _Matriz(versao)
    base.padroes()
    base.dados(cw)
    melhor, melhor_p = None, None
    for k in (range(8) if mascara is None else (mascara,)):
        q = _Matriz(versao)
        q.m = [ln[:] for ln in base.m]
        q.fixo = base.fixo
        q.mascarar(k)
        q.formato(nivel, k)
        pena = q.penalidade() if mascara is None else 0
        if melhor_p is None or pena < melhor_p:
            melhor, melhor_p = q, pena
    return melhor.m


def svg_data_uri(texto: str, escala: int = 6, margem: int = 4) -> str:
    """O QR como imagem SVG em `data:` (preto no branco, com a margem clara de 4 módulos que a norma pede)."""
    m = matriz(texto)
    n = len(m) + 2 * margem
    caminho = "".join(f"M{x + margem},{y + margem}h1v1h-1z" for y, ln in enumerate(m) for x, c in enumerate(ln) if c)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="{n * escala}" height="{n * escala}" '
           f'shape-rendering="crispEdges"><rect width="{n}" height="{n}" fill="#fff"/>'
           f'<path d="{caminho}" fill="#000"/></svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode("ascii")).decode("ascii")
