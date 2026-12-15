"""Trilha de auditoria: só de acréscimo e encadeada por hash."""
import sqlite3
import unittest

import apoio  # noqa: F401

from sentinelscope.auditoria import GENESE, Auditoria
from sentinelscope.banco import Banco


class TestAuditoria(unittest.TestCase):
    def setUp(self):
        self.banco = Banco(":memory:")
        self.aud = Auditoria(self.banco)
        for i in range(5):
            self.aud.registrar(usuario="ana", acao=f"acao.{i}", resultado="ok", projeto_id=1, ferramenta="t",
                               escopo_hash="e" * 64, configuracao={"i": i}, detalhes={"n": i})

    def test_cadeia(self):
        linhas = self.banco.todos("SELECT * FROM auditoria ORDER BY seq")
        self.assertEqual(linhas[0]["hash_anterior"], GENESE)
        for a, b in zip(linhas, linhas[1:]):
            self.assertEqual(b["hash_anterior"], a["hash"])
        r = self.aud.verificar()
        self.assertTrue(r.integra)
        self.assertEqual(r.total, 5)

    def test_campos_obrigatorios(self):
        e = self.aud.listar()[0]
        for campo in ("horario", "usuario", "projeto_id", "acao", "ferramenta", "escopo_hash", "configuracao_json",
                      "resultado", "detalhes_json"):
            self.assertIn(campo, e)
        with self.assertRaises(ValueError):
            self.aud.registrar(usuario="ana", acao="x", resultado="talvez")

    def test_update_e_delete_recusados(self):
        with self.assertRaises(sqlite3.DatabaseError):
            self.banco.executar("UPDATE auditoria SET resultado = 'erro' WHERE seq = 2")
        with self.assertRaises(sqlite3.DatabaseError):
            self.banco.executar("DELETE FROM auditoria WHERE seq = 2")
        self.assertTrue(self.aud.verificar().integra)

    def _sem_gatilhos(self):
        self.banco.executar("DROP TRIGGER auditoria_sem_update")
        self.banco.executar("DROP TRIGGER auditoria_sem_delete")

    def test_edicao_detectada(self):
        self._sem_gatilhos()
        self.banco.executar("UPDATE auditoria SET detalhes_json = '{\"n\":99}' WHERE seq = 3")
        r = self.aud.verificar()
        self.assertFalse(r.integra)
        self.assertEqual(r.primeira_quebra, 3)

    def test_linha_apagada_detectada(self):
        self._sem_gatilhos()
        self.banco.executar("DELETE FROM auditoria WHERE seq = 2")
        r = self.aud.verificar()
        self.assertFalse(r.integra)
        self.assertEqual(r.primeira_quebra, 3)

    def test_gatilho_apagado_detectado(self):
        self.assertTrue(self.aud.verificar().integra)
        self.banco.executar("DROP TRIGGER auditoria_sem_update")
        r = self.aud.verificar()
        self.assertFalse(r.integra)
        self.assertIn("auditoria_sem_update", r.motivo)

    def test_hash_trocado_detectado(self):
        self._sem_gatilhos()
        self.banco.executar("UPDATE auditoria SET hash = ? WHERE seq = 5", ("f" * 64,))
        self.assertFalse(self.aud.verificar().integra)


if __name__ == "__main__":
    unittest.main()
