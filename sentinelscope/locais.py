r"""Onde ficam os dados deste computador: fora da pasta do projeto (OneDrive) e do git.

- Windows: %LOCALAPPDATA%\SentinelScope
- outro sistema: $XDG_DATA_HOME/sentinelscope, ou ~/.local/share/sentinelscope
- `SENTINELSCOPE_PASTA_DADOS` troca a pasta em qualquer sistema.

Lá ficam o banco (`sentinelscope.sqlite3`), o código de primeiro acesso (`primeiro-acesso.txt`, só enquanto não
existe usuário), o segredo do app no ar (`instancia.chave`, que prova ao atalho que a porta é mesmo deste app) e os
registros do app aberto pelo atalho (`logs/`).
"""
from __future__ import annotations

import os
from pathlib import Path


def pasta_dados() -> Path:
    pasta = os.environ.get("SENTINELSCOPE_PASTA_DADOS")
    if pasta:
        return Path(pasta)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise RuntimeError("LOCALAPPDATA não definido: os dados não vão para a pasta do projeto (OneDrive). "
                               "Use SENTINELSCOPE_PASTA_DADOS ou --banco.")
        return Path(base) / "SentinelScope"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "sentinelscope"


def banco_padrao() -> Path:
    return pasta_dados() / "sentinelscope.sqlite3"


def arquivo_trava_instancia(banco: Path) -> Path:
    """Trava exclusiva da pasta de dados: um app (ou `api`) por vez, em qualquer porta."""
    return Path(banco).parent / "instancia.lock"


def arquivo_chave_instancia(banco: Path) -> Path:
    """Segredo do app que está no ar (novo a cada abertura). Quem só ocupa a porta não o tem."""
    return Path(banco).parent / "instancia.chave"


def arquivo_primeiro_acesso(banco: Path) -> Path:
    """Ao lado do banco: quem pode ler o banco já é dono dos dados."""
    return Path(banco).parent / "primeiro-acesso.txt"
