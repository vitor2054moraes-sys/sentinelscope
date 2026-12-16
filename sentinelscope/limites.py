"""Limites de execução (taxa, concorrência, duração, requisições) e controle de pausa, retomada e parada.

Cada limite tem um TETO no código. Valor acima do teto é recusado (LimiteInvalido), nunca ajustado em silêncio.
`ControleExecucao.requisicao(alvo)` é a única porta para fazer uma requisição: ela espera a vez (taxa e
concorrência), espera enquanto a execução está pausada e levanta ExecucaoParada na hora em que alguém para.
"""
from __future__ import annotations

import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields

TETO = {
    "taxa_por_segundo": 10.0,
    "concorrencia": 4,
    "duracao_s": 3600.0,
    "requisicoes_total": 5000,
    "requisicoes_por_alvo": 500,
    "tempo_limite_s": 15.0,
}


class LimiteInvalido(ValueError):
    pass


class ExecucaoParada(RuntimeError):
    """A execução foi parada (por pedido ou por limite esgotado): nenhuma requisição nova começa."""


class LimiteAtingido(ExecucaoParada):
    """Limite global esgotado (duração ou total de requisições): a execução para."""


class LimiteDoAlvo(RuntimeError):
    """Este alvo já usou todas as requisições permitidas; os outros alvos seguem."""


@dataclass(frozen=True)
class Limites:
    taxa_por_segundo: float = 2.0
    concorrencia: int = 1
    duracao_s: float = 300.0
    requisicoes_total: int = 100
    requisicoes_por_alvo: int = 20
    tempo_limite_s: float = 5.0

    def __post_init__(self):
        for f in fields(self):
            v = getattr(self, f.name)
            inteiro = f.type in ("int", int)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or (inteiro and not isinstance(v, int)):
                raise LimiteInvalido(f"{f.name}: precisa ser {'inteiro' if inteiro else 'número'}")
            if not v > 0:
                raise LimiteInvalido(f"{f.name}: precisa ser maior que zero")
            if v > TETO[f.name]:
                raise LimiteInvalido(f"{f.name}: {v} passa do teto {TETO[f.name]}")

    @classmethod
    def de_dict(cls, dados: dict | None) -> "Limites":
        if dados is not None and not isinstance(dados, dict):
            raise LimiteInvalido("limites: precisa ser um objeto {nome: valor}")
        dados = dict(dados or {})
        conhecidos = {f.name for f in fields(cls)}
        desconhecidos = set(dados) - conhecidos
        if desconhecidos:
            raise LimiteInvalido(f"limites desconhecidos: {', '.join(sorted(desconhecidos))}")
        return cls(**dados)

    def como_dict(self) -> dict:
        return asdict(self)


ESTADOS = ("pronta", "executando", "pausada", "parada", "concluida")


class ControleExecucao:
    def __init__(self, limites: Limites, relogio=time.monotonic, ja_feitas: int = 0,
                 por_alvo_feitas: dict[str, int] | None = None):
        """`ja_feitas`/`por_alvo_feitas`: requisições que a MESMA execução já fez antes de ser interrompida. Na
        continuação elas contam para os tetos aprovados (a continuação não ganha um orçamento novo)."""
        self.limites = limites
        self._relogio = relogio
        self._cond = threading.Condition()
        self._estado = "pronta"
        self._motivo_parada = ""
        self._inicio: float | None = None
        self._proxima_vez = 0.0
        self._em_andamento = 0
        self.total = int(ja_feitas)
        self.por_alvo: Counter[str] = Counter(por_alvo_feitas or {})

    # ---- estado
    @property
    def estado(self) -> str:
        return self._estado

    @property
    def motivo_parada(self) -> str:
        return self._motivo_parada

    def iniciar(self) -> None:
        with self._cond:
            if self._estado != "pronta":
                raise ExecucaoParada(f"não dá para iniciar uma execução {self._estado}")
            self._estado = "executando"
            self._inicio = self._relogio()
            self._cond.notify_all()

    def pausar(self) -> None:
        with self._cond:
            if self._estado == "executando":
                self._estado = "pausada"
                self._cond.notify_all()

    def retomar(self) -> None:
        with self._cond:
            if self._estado == "pausada":
                self._estado = "executando"
                self._cond.notify_all()

    def parar(self, motivo: str = "parada pelo operador") -> None:
        """Parada imediata: quem está esperando a vez sai na hora; nenhuma requisição nova começa."""
        with self._cond:
            if self._estado not in ("parada", "concluida"):
                self._estado = "parada"
                self._motivo_parada = motivo
                self._cond.notify_all()

    def concluir(self) -> None:
        with self._cond:
            if self._estado in ("executando", "pausada"):
                self._estado = "concluida"
                self._cond.notify_all()

    def restante_s(self) -> float:
        """Quanto falta da duração máxima (o tempo-limite de uma ferramenta que roda de uma vez só)."""
        if self._inicio is None:
            return self.limites.duracao_s
        return max(0.0, self.limites.duracao_s - (self._relogio() - self._inicio))

    # ---- a porta de cada requisição
    def _parar_por_limite(self, motivo: str) -> None:
        self._estado = "parada"
        self._motivo_parada = motivo
        self._cond.notify_all()
        raise LimiteAtingido(motivo)

    @contextmanager
    def requisicao(self, alvo: str):
        lim = self.limites
        with self._cond:
            while True:
                if self._estado in ("parada", "concluida", "pronta"):
                    raise ExecucaoParada(self._motivo_parada or f"execução {self._estado}")
                agora = self._relogio()
                if agora - self._inicio >= lim.duracao_s:
                    self._parar_por_limite(f"duração máxima atingida ({lim.duracao_s} s)")
                if self._estado == "pausada" or self._em_andamento >= lim.concorrencia:
                    self._cond.wait(timeout=0.05)
                    continue
                if self.total >= lim.requisicoes_total:
                    self._parar_por_limite(f"total de requisições atingido ({lim.requisicoes_total})")
                if self.por_alvo[alvo] >= lim.requisicoes_por_alvo:
                    raise LimiteDoAlvo(f"limite de requisições do alvo {alvo} atingido ({lim.requisicoes_por_alvo})")
                espera = self._proxima_vez - agora
                if espera > 0:
                    self._cond.wait(timeout=min(espera, 0.05))
                    continue
                self._proxima_vez = max(agora, self._proxima_vez) + 1.0 / lim.taxa_por_segundo
                self.total += 1
                self.por_alvo[alvo] += 1
                self._em_andamento += 1
                break
        try:
            yield
        finally:
            with self._cond:
                self._em_andamento -= 1
                self._cond.notify_all()
