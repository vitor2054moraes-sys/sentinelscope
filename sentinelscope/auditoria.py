"""Trilha de auditoria só de acréscimo, encadeada por hash.

Cada evento guarda usuário, projeto, ação, ferramenta, hash do escopo, configuração, resultado e detalhes, todos
REDIGIDOS antes de gravar. `hash = SHA-256(hash_anterior + "\\n" + JSON canônico do evento)`. A primeira linha usa
64 zeros como hash anterior. `verificar()` refaz a cadeia e aponta a primeira linha que não confere.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .banco import Banco, agora_utc
from .redacao import redigir_obj, redigir_texto

GENESE = "0" * 64
RESULTADOS = ("ok", "negado", "bloqueado", "erro")
_CAMPOS = ("seq", "horario", "usuario", "projeto_id", "acao", "ferramenta", "escopo_hash", "configuracao_json",
           "resultado", "detalhes_json", "hash_anterior")


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def calcular_hash(evento: dict) -> str:
    canon = _json({c: evento[c] for c in _CAMPOS})
    return hashlib.sha256((evento["hash_anterior"] + "\n" + canon).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ResultadoVerificacao:
    integra: bool
    total: int
    primeira_quebra: int | None = None
    motivo: str = ""


class Auditoria:
    def __init__(self, banco: Banco, relogio=agora_utc):
        self.banco = banco
        self._relogio = relogio

    def registrar(self, *, usuario: str, acao: str, resultado: str, projeto_id: int | None = None,
                  ferramenta: str | None = None, escopo_hash: str | None = None,
                  configuracao: dict | None = None, detalhes: dict | None = None) -> dict:
        if resultado not in RESULTADOS:
            raise ValueError(f"resultado inválido: {resultado!r}")
        with self.banco.transacao():
            ultimo = self.banco.um("SELECT seq, hash FROM auditoria ORDER BY seq DESC LIMIT 1")
            evento = {
                "seq": (ultimo["seq"] + 1) if ultimo else 1,
                "horario": self._relogio(),
                "usuario": redigir_texto(usuario),
                "projeto_id": projeto_id,
                "acao": acao,
                "ferramenta": ferramenta,
                "escopo_hash": escopo_hash,
                "configuracao_json": _json(redigir_obj(configuracao or {})),
                "resultado": resultado,
                "detalhes_json": _json(redigir_obj(detalhes or {})),
                "hash_anterior": ultimo["hash"] if ultimo else GENESE,
            }
            evento["hash"] = calcular_hash(evento)
            colunas = ", ".join(_CAMPOS + ("hash",))
            marcas = ", ".join("?" for _ in range(len(_CAMPOS) + 1))
            self.banco.executar(f"INSERT INTO auditoria ({colunas}) VALUES ({marcas})",
                                tuple(evento[c] for c in _CAMPOS) + (evento["hash"],))
        return evento

    def listar(self, projeto_id: int | None = None, limite: int = 200) -> list[dict]:
        limite = max(1, min(int(limite), 1000))
        if projeto_id is None:
            linhas = self.banco.todos("SELECT * FROM auditoria ORDER BY seq DESC LIMIT ?", (limite,))
        else:
            linhas = self.banco.todos("SELECT * FROM auditoria WHERE projeto_id = ? ORDER BY seq DESC LIMIT ?",
                                      (projeto_id, limite))
        return [dict(l) for l in linhas]

    GATILHOS = ("auditoria_sem_update", "auditoria_sem_delete")

    def verificar(self) -> ResultadoVerificacao:
        """Confere a cadeia. Limite: quem tem o arquivo pode apagar o FIM da trilha ou refazer a cadeia inteira; isso
        só aparece comparando com uma âncora guardada fora (por exemplo, o `ultimo_hash()` anotado em outro lugar)."""
        anterior = GENESE
        esperado_seq = 1
        total = 0
        for linha in self.banco.todos("SELECT * FROM auditoria ORDER BY seq"):
            evento = dict(linha)
            total += 1
            if evento["seq"] != esperado_seq:
                return ResultadoVerificacao(False, total, evento["seq"], f"sequência pulou de {esperado_seq - 1} "
                                                                         f"para {evento['seq']} (linha apagada?)")
            if evento["hash_anterior"] != anterior:
                return ResultadoVerificacao(False, total, evento["seq"], "hash_anterior não confere")
            if calcular_hash(evento) != evento["hash"]:
                return ResultadoVerificacao(False, total, evento["seq"], "conteúdo alterado (hash não confere)")
            anterior = evento["hash"]
            esperado_seq += 1
        # cadeia certa, mas sem os gatilhos a trilha deixou de ser só de acréscimo: alguém mexeu no esquema
        existentes = {l["name"] for l in self.banco.todos("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        faltam = [g for g in self.GATILHOS if g not in existentes]
        if faltam:
            return ResultadoVerificacao(False, total, None, f"gatilho de só-acréscimo ausente: {', '.join(faltam)}")
        return ResultadoVerificacao(True, total)

    def ultimo_hash(self) -> str:
        linha = self.banco.um("SELECT hash FROM auditoria ORDER BY seq DESC LIMIT 1")
        return linha["hash"] if linha else GENESE
