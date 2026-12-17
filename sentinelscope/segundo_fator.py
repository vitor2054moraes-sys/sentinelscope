"""Segundo fator (aplicativo autenticador + códigos de recuperação) e as sessões que ele abre.

Pedido do adm (16/12/2026): "E segundo fator no SentinelScope? sim". Mesmo desenho do Rêmora (sessão 40) e do
`kit_seguranca.segundo_fator`, no banco do app:

- O **token** do usuário continua sendo o 1º fator (256 bits, só o hash no banco).
- Com o 2º fator ATIVO, o token sozinho não entra mais: `entrar(token, código)` abre uma **sessão** curta (token de
  sessão novo, só o hash no banco), que é o que a interface usa. A sessão vence em `SESSAO_MAX` e cai com
  `SESSAO_OCIOSA` sem uso.
- **Obrigatório para o papel admin** (quem gerencia usuários). Admin sem 2º fator fica em PENDÊNCIA na API: só alcança o
  cadastro (ver `api.PENDENCIA_LIBERA`). Para os outros papéis, é escolha de cada um.
- **Códigos de recuperação:** 10, de 120 bits, gerados ao ativar; aparecem UMA vez; no banco só o HMAC com uma chave do
  app (guardada pelo cofre). Uso único por `UPDATE … WHERE usado_em IS NULL`.
- **Uso único do TOTP:** o passo aceito fica gravado; o mesmo código, ou um anterior, não vale de novo.
- **Tentativas:** `TENTATIVAS` erros seguidos de código (aplicativo ou recuperação) travam o 2º fator do usuário por
  `ESPERA`. O acerto zera. O atacante já precisaria ter o token.
- **Perdi o celular:** um código de recuperação; ou um admin zera o de OUTRO usuário (`zerar`); ou, sem admin nenhum
  com acesso, a linha de comando no computador (`python -m sentinelscope zerar-segundo-fator NOME`).

A semente fica cifrada pelo `cofre` (DPAPI no Windows), amarrada ao id do usuário.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import qrcode, totp
from .banco import Banco
from .cofre import Cofre
from .erros import Negado
from .projetos import formatar_horario

EMISSOR = "SentinelScope"
CODIGOS = 10
TENTATIVAS = 5
ESPERA = timedelta(minutes=15)
SESSAO_MAX = timedelta(hours=8)
SESSAO_OCIOSA = timedelta(minutes=30)
PREFIXO_SESSAO = "s1."      # o token de sessão se distingue do token do usuário já pela forma
_GERADOR = totp.Totp(EMISSOR)


class CodigoInvalido(Negado):
    """Código do aplicativo (ou de recuperação) errado, repetido ou já usado."""


def _hash(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _ler(txt: str | None) -> datetime | None:
    return datetime.strptime(txt, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if txt else None


class SegundoFator:
    def __init__(self, banco: Banco, agora: Callable[[], datetime], cofre: Cofre | None = None):
        self.banco = banco
        self.agora = agora
        self.cofre = cofre or Cofre()
        self._chave_rec: bytes | None = None

    # ------------------------------------------------------------------ peças
    def _txt(self, quando: datetime) -> str:
        return formatar_horario(quando)

    def _contexto(self, uid: int) -> str:
        return f"segundo-fator/{uid}"

    def _chave(self) -> bytes:
        """Chave dos HMAC dos códigos de recuperação: criada na primeira vez, guardada pelo cofre no próprio banco."""
        if self._chave_rec is None:
            with self.banco.transacao():
                linha = self.banco.um("SELECT valor FROM segredos_app WHERE nome = 'recuperacao'")
                if linha is None:
                    nova = secrets.token_hex(32)
                    self.banco.executar("INSERT INTO segredos_app (nome, valor) VALUES ('recuperacao', ?)",
                                        (self.cofre.proteger_texto(nova, "segredos/recuperacao"),))
                    self._chave_rec = bytes.fromhex(nova)
                else:
                    self._chave_rec = bytes.fromhex(self.cofre.abrir_texto(linha["valor"], "segredos/recuperacao"))
        return self._chave_rec

    def _hmac_rec(self, uid: int, normal: str) -> str:
        return hmac.new(self._chave(), f"{uid}:{normal}".encode("ascii"), hashlib.sha256).hexdigest()

    def _linha(self, uid: int):
        return self.banco.um("SELECT * FROM segundo_fator WHERE usuario_id = ?", (uid,))

    def _semente(self, uid: int, guardada: str) -> str:
        return self.cofre.abrir_texto(guardada, self._contexto(uid))

    def _gerar_codigos(self, uid: int) -> list[str]:
        """Troca TODOS os códigos do usuário por 10 novos (dentro da transação de quem chama)."""
        codigos = [totp.novo_codigo_recuperacao() for _ in range(CODIGOS)]
        self.banco.executar("DELETE FROM codigos_recuperacao WHERE usuario_id = ?", (uid,))
        for c in codigos:
            self.banco.executar("INSERT INTO codigos_recuperacao (codigo_hmac, usuario_id, usado_em) VALUES (?, ?, NULL)",
                                (self._hmac_rec(uid, totp.normalizar_recuperacao(c)), uid))
        return codigos

    # ------------------------------------------------------------------ situação
    def ativo(self, uid: int) -> bool:
        linha = self._linha(uid)
        return bool(linha and linha["semente"])

    def restantes(self, uid: int) -> int:
        return self.banco.um("SELECT count(*) FROM codigos_recuperacao WHERE usuario_id = ? AND usado_em IS NULL",
                             (uid,))[0]

    # ------------------------------------------------------------------ conferir um código
    def conferir(self, uid: int, codigo: str | None, *, recuperacao: bool = True) -> str:
        """'totp' ou 'recuperacao'; senão `CodigoInvalido`. Conta erros seguidos e trava por `ESPERA`."""
        codigo = str(codigo or "")[:64]
        with self.banco.transacao():
            linha = self._linha(uid)
            if not linha or not linha["semente"]:
                raise CodigoInvalido("o segundo fator não está ativo para este usuário")
            agora = self.agora()
            fim = _ler(linha["bloqueado_ate"])
            if fim and fim > agora:
                raise CodigoInvalido(f"códigos errados demais: tente de novo depois de {formatar_horario(fim)}")
            tipo = None
            normal = totp.normalizar_recuperacao(codigo) if recuperacao else None
            if normal is not None:
                cur = self.banco.executar("UPDATE codigos_recuperacao SET usado_em = ? WHERE codigo_hmac = ? AND "
                                          "usuario_id = ? AND usado_em IS NULL",
                                          (self._txt(agora), self._hmac_rec(uid, normal), uid))
                tipo = "recuperacao" if cur.rowcount == 1 else None
            else:
                passo = _GERADOR.verificar(self._semente(uid, linha["semente"]), codigo, agora.timestamp(),
                                           linha["ultimo_passo"])
                if passo is not None:
                    self.banco.executar("UPDATE segundo_fator SET ultimo_passo = ? WHERE usuario_id = ?", (passo, uid))
                    tipo = "totp"
            if tipo:
                self.banco.executar("UPDATE segundo_fator SET erros = 0, bloqueado_ate = NULL WHERE usuario_id = ?", (uid,))
                return tipo
            erros = linha["erros"] + 1
            trava = self._txt(agora + ESPERA) if erros >= TENTATIVAS else None
            self.banco.executar("UPDATE segundo_fator SET erros = ?, bloqueado_ate = ? WHERE usuario_id = ?",
                                (0 if trava else erros, trava, uid))
        # fora da transação: a contagem do erro já foi gravada (um raise dentro desfaria tudo)
        raise CodigoInvalido("código de recuperação incorreto ou já usado" if normal is not None
                             else "código do aplicativo incorreto ou repetido")

    # ------------------------------------------------------------------ cadastro
    def iniciar(self, uid: int, nome: str) -> dict:
        """Nova semente PENDENTE (só vale depois de `confirmar`). Quem chama confere antes se pode trocar."""
        semente = totp.novo_segredo()
        with self.banco.transacao():
            self.banco.executar("INSERT INTO segundo_fator (usuario_id) VALUES (?) ON CONFLICT(usuario_id) DO NOTHING", (uid,))
            self.banco.executar("UPDATE segundo_fator SET pendente = ? WHERE usuario_id = ?",
                                (self.cofre.proteger_texto(semente, self._contexto(uid)), uid))
        uri = _GERADOR.uri(semente, nome)
        return {"segredo": semente, "uri": uri, "qr": qrcode.svg_data_uri(uri)}

    def confirmar(self, uid: int, codigo: str | None) -> list[str]:
        """Um código certo da semente pendente a ativa (troca a antiga, se havia) e devolve os 10 códigos."""
        with self.banco.transacao():
            linha = self._linha(uid)
            if not linha or not linha["pendente"]:
                raise CodigoInvalido("comece o cadastro primeiro (gere o QR code)")
            passo = _GERADOR.verificar(self._semente(uid, linha["pendente"]), str(codigo or "")[:16],
                                       self.agora().timestamp())
            if passo is not None:
                self.banco.executar("UPDATE segundo_fator SET semente = pendente, pendente = NULL, ultimo_passo = ?, "
                                    "erros = 0, bloqueado_ate = NULL, ativo_em = ? WHERE usuario_id = ?",
                                    (passo, self._txt(self.agora()), uid))
                codigos = self._gerar_codigos(uid)
                self.banco.executar("DELETE FROM sessoes WHERE usuario_id = ?", (uid,))
                return codigos
        raise CodigoInvalido("código do aplicativo incorreto: confira a hora do celular e digite o código atual")

    def novos_codigos(self, uid: int) -> list[str]:
        with self.banco.transacao():
            return self._gerar_codigos(uid)

    def zerar(self, uid: int, *, sessoes: bool = True) -> bool:
        """Tira o 2º fator, os códigos e (com `sessoes`) as sessões do usuário. True se havia algo."""
        with self.banco.transacao():
            havia = self.ativo(uid)
            self.banco.executar("DELETE FROM segundo_fator WHERE usuario_id = ?", (uid,))
            self.banco.executar("DELETE FROM codigos_recuperacao WHERE usuario_id = ?", (uid,))
            if sessoes:
                self.banco.executar("DELETE FROM sessoes WHERE usuario_id = ?", (uid,))
        return havia

    # ------------------------------------------------------------------ sessões
    def abrir_sessao(self, uid: int) -> dict:
        token = PREFIXO_SESSAO + secrets.token_urlsafe(32)
        agora = self.agora()
        expira = agora + SESSAO_MAX
        with self.banco.transacao():
            self.banco.executar("DELETE FROM sessoes WHERE expira_em < ?", (self._txt(agora),))   # faxina
            self.banco.executar("INSERT INTO sessoes (token_hash, usuario_id, criada_em, expira_em, ultimo_uso) "
                                "VALUES (?, ?, ?, ?, ?)", (_hash(token), uid, self._txt(agora), self._txt(expira),
                                                           self._txt(agora)))
        return {"token_sessao": token, "expira_em": self._txt(expira)}

    def usuario_da_sessao(self, token: str) -> int | None:
        """O id do usuário ATIVO dono da sessão (renova o último uso), ou None se venceu, caiu por inatividade ou não existe."""
        agora = self.agora()
        with self.banco.transacao():
            linha = self.banco.um("SELECT s.* FROM sessoes s JOIN usuarios u ON u.id = s.usuario_id "
                                  "WHERE s.token_hash = ? AND u.ativo = 1", (_hash(token),))
            if linha is None:
                return None
            if _ler(linha["expira_em"]) <= agora or _ler(linha["ultimo_uso"]) + SESSAO_OCIOSA <= agora:
                self.banco.executar("DELETE FROM sessoes WHERE token_hash = ?", (linha["token_hash"],))
                return None
            self.banco.executar("UPDATE sessoes SET ultimo_uso = ? WHERE token_hash = ?", (self._txt(agora), linha["token_hash"]))
            return linha["usuario_id"]

    def fechar_sessao(self, token: str) -> bool:
        return self.banco.executar("DELETE FROM sessoes WHERE token_hash = ?", (_hash(token),)).rowcount == 1

    def fechar_sessoes(self, uid: int) -> int:
        return self.banco.executar("DELETE FROM sessoes WHERE usuario_id = ?", (uid,)).rowcount


__all__ = ["SegundoFator", "CodigoInvalido", "PREFIXO_SESSAO", "CODIGOS", "TENTATIVAS"]
