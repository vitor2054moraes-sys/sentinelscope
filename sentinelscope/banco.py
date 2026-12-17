"""Banco SQLite (biblioteca padrão). Esquema da Etapa 1, descrito em docs/02_modelo_de_dados.md.

A tabela `auditoria` é só de acréscimo: gatilhos recusam UPDATE e DELETE.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

EXECUCOES = """CREATE TABLE IF NOT EXISTS execucoes (
    id                 INTEGER PRIMARY KEY,
    projeto_id         INTEGER NOT NULL REFERENCES projetos(id),
    ferramenta         TEXT NOT NULL,
    modo               TEXT NOT NULL CHECK (modo IN ('passivo', 'ativo')),
    alvos_json         TEXT NOT NULL,
    limites_json       TEXT NOT NULL,
    escopo_hash        TEXT NOT NULL,
    solicitada_por     INTEGER NOT NULL REFERENCES usuarios(id),
    solicitada_em      TEXT NOT NULL,
    frase_confirmacao  TEXT NOT NULL,
    estado             TEXT NOT NULL CHECK (estado IN ('aguardando_aprovacao', 'aprovada', 'recusada', 'executando',
                                                       'pausada', 'parada', 'concluida', 'erro', 'interrompida')),
    iniciada_em        TEXT,
    terminada_em       TEXT,
    resumo_json        TEXT NOT NULL DEFAULT '{}'
);
"""

ESCOPO_ITENS = """CREATE TABLE IF NOT EXISTS escopo_itens (
    id          INTEGER PRIMARY KEY,
    projeto_id  INTEGER NOT NULL REFERENCES projetos(id),
    efeito      TEXT NOT NULL CHECK (efeito IN ('incluir', 'excluir')),
    tipo        TEXT NOT NULL CHECK (tipo IN ('dominio', 'curinga', 'ip', 'rede', 'url', 'porta', 'pasta')),
    valor       TEXT NOT NULL,
    observacao  TEXT NOT NULL DEFAULT '',
    criado_por  INTEGER NOT NULL REFERENCES usuarios(id),
    criado_em   TEXT NOT NULL,
    UNIQUE (projeto_id, efeito, tipo, valor)
);
"""

# tabelas cujo CHECK mudou: (nome, DDL atual, marca que só o DDL novo tem). Banco antigo é refeito na abertura.
MIGRACOES = (("execucoes", EXECUCOES, "'interrompida'"), ("escopo_itens", ESCOPO_ITENS, "'pasta'"))

ESQUEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS usuarios (
    id          INTEGER PRIMARY KEY,
    nome        TEXT NOT NULL UNIQUE CHECK (length(nome) BETWEEN 2 AND 64),
    token_hash  TEXT NOT NULL UNIQUE,
    ativo       INTEGER NOT NULL DEFAULT 1 CHECK (ativo IN (0, 1)),
    criado_em   TEXT NOT NULL
);

-- quem já viu o guia de primeiro acesso da interface (só preferência: não dá nem tira permissão)
CREATE TABLE IF NOT EXISTS guia_visto (
    usuario_id  INTEGER PRIMARY KEY REFERENCES usuarios(id),
    visto_em    TEXT NOT NULL
);

-- segundo fator (sessão 02): semente cifrada pelo cofre (DPAPI no Windows), amarrada ao usuário; NULL = não ativo
CREATE TABLE IF NOT EXISTS segundo_fator (
    usuario_id     INTEGER PRIMARY KEY REFERENCES usuarios(id),
    semente        TEXT,
    pendente       TEXT,
    ultimo_passo   INTEGER,
    erros          INTEGER NOT NULL DEFAULT 0,
    bloqueado_ate  TEXT,
    ativo_em       TEXT
);

-- códigos de recuperação: só o HMAC (chave em segredos_app), uso único
CREATE TABLE IF NOT EXISTS codigos_recuperacao (
    codigo_hmac  TEXT PRIMARY KEY,
    usuario_id   INTEGER NOT NULL REFERENCES usuarios(id),
    usado_em     TEXT
);
CREATE INDEX IF NOT EXISTS codigos_recuperacao_usuario ON codigos_recuperacao(usuario_id);

-- sessões abertas com o segundo fator: só o hash do token de sessão
CREATE TABLE IF NOT EXISTS sessoes (
    token_hash  TEXT PRIMARY KEY,
    usuario_id  INTEGER NOT NULL REFERENCES usuarios(id),
    criada_em   TEXT NOT NULL,
    expira_em   TEXT NOT NULL,
    ultimo_uso  TEXT NOT NULL
);

-- segredos do próprio app, cada um guardado pelo cofre
CREATE TABLE IF NOT EXISTS segredos_app (
    nome   TEXT PRIMARY KEY,
    valor  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS papeis_usuario (
    usuario_id  INTEGER NOT NULL REFERENCES usuarios(id),
    papel       TEXT NOT NULL CHECK (papel IN ('admin', 'aprovador', 'operador', 'leitor')),
    PRIMARY KEY (usuario_id, papel)
);

CREATE TABLE IF NOT EXISTS projetos (
    id                 INTEGER PRIMARY KEY,
    nome               TEXT NOT NULL UNIQUE,
    responsavel        TEXT NOT NULL,
    objetivo           TEXT NOT NULL,
    autorizacao_ref    TEXT NOT NULL,
    inicio             TEXT NOT NULL,
    fim                TEXT NOT NULL,
    frase_confirmacao  TEXT NOT NULL,
    confirmado_por     INTEGER NOT NULL REFERENCES usuarios(id),
    confirmado_em      TEXT NOT NULL,
    estado             TEXT NOT NULL DEFAULT 'ativo' CHECK (estado IN ('ativo', 'encerrado')),
    CHECK (inicio < fim)
);

{ESCOPO_ITENS}

{EXECUCOES}
CREATE TABLE IF NOT EXISTS aprovacoes (
    id            INTEGER PRIMARY KEY,
    execucao_id   INTEGER NOT NULL REFERENCES execucoes(id),
    aprovador_id  INTEGER NOT NULL REFERENCES usuarios(id),
    decisao       TEXT NOT NULL CHECK (decisao IN ('aprovada', 'recusada')),
    justificativa TEXT NOT NULL CHECK (length(trim(justificativa)) > 0),
    decidido_em   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS achados (
    id                    INTEGER PRIMARY KEY,
    projeto_id            INTEGER NOT NULL REFERENCES projetos(id),
    execucao_id           INTEGER NOT NULL REFERENCES execucoes(id),
    regra_id              TEXT NOT NULL,
    titulo                TEXT NOT NULL,
    severidade            TEXT NOT NULL CHECK (severidade IN ('critica', 'alta', 'media', 'baixa', 'informativa')),
    confianca             TEXT NOT NULL CHECK (confianca IN ('alta', 'media', 'baixa')),
    ativo                 TEXT NOT NULL,
    local                 TEXT NOT NULL,
    descricao             TEXT NOT NULL,
    impacto               TEXT NOT NULL,
    recomendacao          TEXT NOT NULL,
    limitacoes            TEXT NOT NULL,
    chave_dedup           TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'aberto'
                          CHECK (status IN ('aberto', 'aceito', 'corrigido', 'falso_positivo')),
    status_justificativa  TEXT NOT NULL DEFAULT '',
    primeira_vez          TEXT NOT NULL,
    ultima_vez            TEXT NOT NULL,
    UNIQUE (projeto_id, chave_dedup)
);

CREATE TABLE IF NOT EXISTS evidencias (
    id                 INTEGER PRIMARY KEY,
    achado_id          INTEGER NOT NULL REFERENCES achados(id),
    execucao_id        INTEGER NOT NULL REFERENCES execucoes(id),
    tipo               TEXT NOT NULL,
    conteudo_redigido  TEXT NOT NULL CHECK (length(conteudo_redigido) <= 4096),
    sha256             TEXT NOT NULL,
    criada_em          TEXT NOT NULL,
    reter_ate          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auditoria (
    seq                INTEGER PRIMARY KEY,
    horario            TEXT NOT NULL,
    usuario            TEXT NOT NULL,
    projeto_id         INTEGER,
    acao               TEXT NOT NULL,
    ferramenta         TEXT,
    escopo_hash        TEXT,
    configuracao_json  TEXT NOT NULL,
    resultado          TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'bloqueado', 'erro')),
    detalhes_json      TEXT NOT NULL,
    hash_anterior      TEXT NOT NULL,
    hash               TEXT NOT NULL UNIQUE
);

CREATE TRIGGER IF NOT EXISTS auditoria_sem_update BEFORE UPDATE ON auditoria
BEGIN SELECT RAISE(ABORT, 'auditoria: trilha só de acréscimo (UPDATE recusado)'); END;

CREATE TRIGGER IF NOT EXISTS auditoria_sem_delete BEFORE DELETE ON auditoria
BEGIN SELECT RAISE(ABORT, 'auditoria: trilha só de acréscimo (DELETE recusado)'); END;
""".replace("{EXECUCOES}", EXECUCOES).replace("{ESCOPO_ITENS}", ESCOPO_ITENS)


def agora_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


class Banco:
    """Uma conexão compartilhada, protegida por trava (a API usa várias threads)."""

    def __init__(self, caminho: str | Path = ":memory:"):
        if str(caminho) != ":memory:":
            Path(caminho).parent.mkdir(parents=True, exist_ok=True)
        self.caminho = str(caminho)
        self.trava = threading.RLock()
        self.con = sqlite3.connect(self.caminho, check_same_thread=False, isolation_level=None)
        self.con.row_factory = sqlite3.Row
        with self.trava:
            self.con.executescript(ESQUEMA)
            self._migrar()

    def _migrar(self) -> None:
        for nome, ddl, marca in MIGRACOES:
            self._refazer_tabela(nome, ddl, marca)

    def _refazer_tabela(self, nome: str, ddl: str, marca: str) -> None:
        """Banco criado antes de um CHECK novo (estado 'interrompida' e tipo 'pasta', 15/12/2026): refaz a tabela.

        O SQLite não muda um CHECK no lugar. O caminho é o recomendado por ele: chaves estrangeiras desligadas, tabela
        nova, cópia de TODAS as linhas (colunas pelo nome), troca de nome e conferência das chaves que apontam para
        ela, tudo numa transação (ou entra tudo, ou nada). As outras tabelas não são tocadas."""
        linha = self.con.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (nome,)).fetchone()
        if linha is None or marca in linha[0]:
            return
        self.con.execute("PRAGMA foreign_keys = OFF")
        try:
            self.con.execute("BEGIN IMMEDIATE")
            try:
                antes = self.con.execute(f'SELECT count(*) FROM "{nome}"').fetchone()[0]
                self.con.execute(ddl.replace(f"CREATE TABLE IF NOT EXISTS {nome} (", f'CREATE TABLE "{nome}_nova" ('))
                colunas = ", ".join(f'"{c[1]}"' for c in self.con.execute(f'PRAGMA table_info("{nome}")'))
                self.con.execute(f'INSERT INTO "{nome}_nova" ({colunas}) SELECT {colunas} FROM "{nome}"')
                self.con.execute(f'DROP TABLE "{nome}"')
                self.con.execute(f'ALTER TABLE "{nome}_nova" RENAME TO "{nome}"')
                depois = self.con.execute(f'SELECT count(*) FROM "{nome}"').fetchone()[0]
                # só o que a troca pode quebrar: quem aponta para esta tabela (um problema antigo noutra tabela não
                # pode impedir o app de abrir)
                quebradas = [r for r in self.con.execute("PRAGMA foreign_key_check") if r[2] == nome]
                if depois != antes or quebradas:
                    raise sqlite3.IntegrityError(f"migração de {nome} não conferiu: nada foi mudado")
                self.con.execute("COMMIT")
            except BaseException:
                self.con.execute("ROLLBACK")
                raise
        finally:
            self.con.execute("PRAGMA foreign_keys = ON")

    def executar(self, sql: str, parametros=()) -> sqlite3.Cursor:
        with self.trava:
            return self.con.execute(sql, parametros)

    def um(self, sql: str, parametros=()) -> sqlite3.Row | None:
        with self.trava:
            return self.con.execute(sql, parametros).fetchone()

    def todos(self, sql: str, parametros=()) -> list[sqlite3.Row]:
        with self.trava:
            return self.con.execute(sql, parametros).fetchall()

    @contextmanager
    def transacao(self):
        """Exclusão mútua (a trava) MAIS transação: ou tudo o que roda dentro entra, ou nada entra.

        `BEGIN IMMEDIATE` pega a trava de escrita do arquivo já no começo, então dois processos no mesmo banco também
        não leem o mesmo `seq` da auditoria. Dentro de outra transação, só junta-se a ela (não abre uma segunda)."""
        with self.trava:
            if self.con.in_transaction:
                yield self
                return
            self.con.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                self.con.execute("ROLLBACK")
                raise
            self.con.execute("COMMIT")

    def fechar(self) -> None:
        with self.trava:
            self.con.close()
