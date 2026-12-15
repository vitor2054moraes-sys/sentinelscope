"""Limites com teto, pausa, retomada e parada imediata."""
import threading
import time
import unittest

import apoio  # noqa: F401  (acerta o sys.path)

from sentinelscope.limites import (TETO, ControleExecucao, ExecucaoParada, LimiteAtingido, LimiteDoAlvo, Limites,
                                   LimiteInvalido)


class TestValores(unittest.TestCase):
    def test_teto_recusado_e_nao_ajustado(self):
        for nome, teto in TETO.items():
            acima = teto * 2 if isinstance(teto, int) else teto + 1
            with self.assertRaises(LimiteInvalido, msg=nome):
                Limites(**{nome: acima})
            Limites(**{nome: teto})  # o teto em si vale

    def test_valores_invalidos(self):
        for nome in TETO:
            for ruim in (0, -1, True, "5", None):
                with self.assertRaises(LimiteInvalido, msg=f"{nome}={ruim!r}"):
                    Limites(**{nome: ruim})
        with self.assertRaises(LimiteInvalido):
            Limites(concorrencia=1.5)
        with self.assertRaises(LimiteInvalido):
            Limites.de_dict({"taxa_por_segundo": 1, "sem_limite": True})
        self.assertEqual(Limites.de_dict(None), Limites())


class TestControle(unittest.TestCase):
    def controle(self, **kw):
        c = ControleExecucao(Limites(**kw))
        c.iniciar()
        return c

    def test_nao_iniciada_nao_requisita(self):
        c = ControleExecucao(Limites())
        with self.assertRaises(ExecucaoParada):
            with c.requisicao("a"):
                pass

    def test_taxa(self):
        c = self.controle(taxa_por_segundo=10, requisicoes_total=10)
        t0 = time.monotonic()
        for _ in range(4):
            with c.requisicao("a"):
                pass
        self.assertGreaterEqual(time.monotonic() - t0, 0.28)  # 3 intervalos de 0,1 s (folga para o relógio)

    def test_total(self):
        c = self.controle(taxa_por_segundo=10, requisicoes_total=3, requisicoes_por_alvo=10)
        for alvo in ("a", "b", "c"):
            with c.requisicao(alvo):
                pass
        with self.assertRaises(LimiteAtingido):
            with c.requisicao("d"):
                pass
        self.assertEqual(c.estado, "parada")
        self.assertEqual(c.total, 3)

    def test_por_alvo(self):
        c = self.controle(taxa_por_segundo=10, requisicoes_por_alvo=2)
        for _ in range(2):
            with c.requisicao("a"):
                pass
        with self.assertRaises(LimiteDoAlvo):
            with c.requisicao("a"):
                pass
        with c.requisicao("b"):  # os outros alvos seguem
            pass
        self.assertEqual(c.estado, "executando")

    def test_duracao(self):
        c = self.controle(taxa_por_segundo=10, duracao_s=0.2)
        with c.requisicao("a"):
            pass
        time.sleep(0.25)
        with self.assertRaises(LimiteAtingido):
            with c.requisicao("a"):
                pass
        self.assertEqual(c.estado, "parada")

    def test_concorrencia(self):
        c = self.controle(taxa_por_segundo=10, concorrencia=1, requisicoes_por_alvo=10)
        ativos, maximo, trava = [0], [0], threading.Lock()

        def trabalho():
            with c.requisicao("a"):
                with trava:
                    ativos[0] += 1
                    maximo[0] = max(maximo[0], ativos[0])
                time.sleep(0.05)
                with trava:
                    ativos[0] -= 1

        threads = [threading.Thread(target=trabalho) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        self.assertEqual(maximo[0], 1)
        self.assertEqual(c.total, 3)

    def _em_thread(self, c):
        saida = {}

        def trabalho():
            try:
                with c.requisicao("a"):
                    saida["ok"] = time.monotonic()
            except ExecucaoParada as e:
                saida["parada"] = (time.monotonic(), str(e))

        t = threading.Thread(target=trabalho)
        t.start()
        return t, saida

    def test_pausa_e_retomada(self):
        c = self.controle(taxa_por_segundo=10)
        c.pausar()
        self.assertEqual(c.estado, "pausada")
        t, saida = self._em_thread(c)
        time.sleep(0.2)
        self.assertEqual(saida, {})  # esperando enquanto pausada
        c.retomar()
        t.join(2)
        self.assertIn("ok", saida)

    def test_parada_imediata_durante_pausa(self):
        c = self.controle(taxa_por_segundo=10)
        c.pausar()
        t, saida = self._em_thread(c)
        time.sleep(0.1)
        antes = time.monotonic()
        c.parar("teste")
        t.join(2)
        self.assertIn("parada", saida)
        self.assertLess(saida["parada"][0] - antes, 0.3)
        self.assertEqual(c.motivo_parada, "teste")

    def test_parada_imediata_esperando_a_vez(self):
        c = self.controle(taxa_por_segundo=0.1)  # uma requisição a cada 10 s
        with c.requisicao("a"):
            pass
        t, saida = self._em_thread(c)  # esta esperaria 10 s
        time.sleep(0.1)
        antes = time.monotonic()
        c.parar()
        t.join(2)
        self.assertIn("parada", saida)
        self.assertLess(saida["parada"][0] - antes, 0.3)

    def test_depois_de_parar_nada_comeca(self):
        c = self.controle()
        c.parar()
        c.retomar()  # retomar não ressuscita uma execução parada
        with self.assertRaises(ExecucaoParada):
            with c.requisicao("a"):
                pass


if __name__ == "__main__":
    unittest.main()
