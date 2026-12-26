"""O relatório que se entrega ao cliente: um arquivo HTML só, sem script e sem nada de fora, que vira PDF pelo "Imprimir" do navegador.

Duas partes para dois leitores: a primeira página responde a quem decide (quanto está em aberto, o que mudou e o que fazer
primeiro); o resto serve a quem corrige (cada achado, com onde, por quê, como corrigir e a evidência redigida).

Não inventa nada: tudo sai do banco. Não há nota, selo nem "aprovado", porque a avaliação é passiva e uma varredura limpa não
prova que o sistema é seguro. O relatório diz isso na própria primeira página.

`montar` faz as contas (puro, testável); `html` só escreve. Todo texto passa por `_t`, que escapa o HTML: título, endereço e
evidência vêm do alvo avaliado, que é terceiro.
"""
from __future__ import annotations

import html as _html
import json
from datetime import datetime

SEVERIDADES = ("critica", "alta", "media", "baixa", "informativa")
ROTULO_SEV = {"critica": "Crítica", "alta": "Alta", "media": "Média", "baixa": "Baixa", "informativa": "Informativa"}
ROTULO_STATUS = {"aberto": "Em aberto", "aceito": "Risco aceito", "corrigido": "Corrigido", "falso_positivo": "Falso positivo"}
FERRAMENTAS = {"checagem-passiva": "Checagem passiva própria (cabeçalhos, cookies, banner de versão, página de erro)",
               "gitleaks": "Gitleaks (segredos esquecidos no código)", "trivy": "Trivy (dependências e configuração)",
               "semgrep": "Semgrep (falhas comuns no código)", "zap": "OWASP ZAP, só navegação e observação"}
PRIMEIRO = 5                     # quantas correções entram em "o que fazer primeiro"
EVIDENCIA_MAX = 1500


def _data(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.strptime(iso[:10], "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        return "—"


def _alvos(ex: dict) -> set[str]:
    feitos = json.loads(ex.get("resumo_json") or "{}").get("alvos_feitos")
    return set(feitos if isinstance(feitos, list) else [])


def montar(*, projeto: dict, escopo: list[dict], execucoes: list[dict], achados: list[dict], vistos: dict[int, set[int]],
           reabertos: set[int], evidencias: dict[int, dict]) -> dict:
    """As contas do relatório.

    `vistos`: {id do achado: ids das execuções em que apareceu}; `reabertos`: achados que estavam corrigidos e voltaram;
    `evidencias`: {id do achado: a evidência mais recente}.
    """
    concluidas = sorted((e for e in execucoes if e["estado"] == "concluida"), key=lambda e: e["id"])
    por_id = {e["id"]: e for e in execucoes}
    saida = {s: [] for s in ROTULO_STATUS}
    novos, sumiram = set(), set()
    for a in achados:
        ids = vistos.get(a["id"]) or {a["execucao_id"]}
        ultima = por_id.get(max(ids))
        # sumiu: a MESMA ferramenta terminou depois uma varredura que cobriu todos os alvos daquela em que ele foi visto, e ele não veio
        if ultima is not None:
            alvos = _alvos(ultima)
            depois = [e for e in concluidas if e["id"] > ultima["id"] and e["ferramenta"] == ultima["ferramenta"]]
            if alvos and any(alvos <= _alvos(e) for e in depois):
                sumiram.add(a["id"])
        # novo: não veio na varredura anterior da mesma ferramenta com os mesmos alvos, e veio na última
        primeira = por_id.get(min(ids))
        if primeira is not None and _alvos(primeira):
            antes = [e for e in concluidas if e["id"] < primeira["id"] and e["ferramenta"] == primeira["ferramenta"]
                     and _alvos(primeira) <= _alvos(e)]
            if antes and a["id"] not in sumiram:
                novos.add(a["id"])
        saida[a["status"]].append(a)
    ordem = {s: i for i, s in enumerate(SEVERIDADES)}
    for lista in saida.values():
        lista.sort(key=lambda a: (ordem[a["severidade"]], a["titulo"], a["id"]))
    abertos = saida["aberto"]
    contagem = {s: sum(1 for a in abertos if a["severidade"] == s) for s in SEVERIDADES}
    # o que fazer primeiro: uma correção só pode resolver vários lugares (a mesma regra em vários endereços)
    grupos: dict[str, list[dict]] = {}
    for a in abertos:
        if a["id"] not in sumiram:
            grupos.setdefault(a["regra_id"], []).append(a)
    primeiro = sorted(grupos.values(), key=lambda g: (min(ordem[a["severidade"]] for a in g), -len(g), g[0]["titulo"]))[:PRIMEIRO]
    datas = [e["terminada_em"] or e["iniciada_em"] for e in concluidas if e["terminada_em"] or e["iniciada_em"]]
    return {"projeto": projeto, "escopo": escopo, "execucoes": sorted(execucoes, key=lambda e: e["id"]), "concluidas": len(concluidas),
            "alvos": sorted(set().union(*[_alvos(e) for e in concluidas])) if concluidas else [], "de": min(datas, default=None),
            "ate": max(datas, default=None), "por_status": saida, "contagem": contagem, "novos": novos, "sumiram": sumiram,
            "reabertos": {a["id"] for a in abertos} & reabertos,
            "primeiro": [{"titulo": g[0]["titulo"], "severidade": min((a["severidade"] for a in g), key=ordem.get), "lugares": len(g),
                          "recomendacao": g[0]["recomendacao"]} for g in primeiro],
            "evidencias": evidencias}


# ------------------------------------------------------------------ o arquivo
def _t(v) -> str:
    return _html.escape("" if v is None else str(v), quote=True)


def _plural(n: int, um: str, varios: str) -> str:
    return f"{n} {um if n == 1 else varios}"


def _selo(sev: str) -> str:
    return f'<span class="selo {_t(sev)}">{_t(ROTULO_SEV.get(sev, sev))}</span>'


ESTILO = """
:root{--tinta:#16202b;--fraca:#51606f;--linha:#cfd6de;--papel:#fff}
*{box-sizing:border-box}
body{margin:0 auto;max-width:820px;padding:40px 28px 64px;font:16px/1.55 "Segoe UI",Arial,sans-serif;color:var(--tinta);background:var(--papel);overflow-wrap:anywhere}
h1{font-size:30px;line-height:1.15;margin:0 0 6px}h2{font-size:21px;margin:44px 0 12px;padding-top:14px;border-top:2px solid var(--tinta)}
h3{font-size:17px;margin:28px 0 6px}p{margin:8px 0}.fraca{color:var(--fraca)}.pequena{font-size:14px}
dl{display:grid;grid-template-columns:190px minmax(0,1fr);gap:6px 16px;margin:18px 0}dt{color:var(--fraca)}dd{margin:0}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:15px}th,td{text-align:left;padding:7px 10px 7px 0;border-bottom:1px solid var(--linha);vertical-align:top}th{color:var(--fraca);font-weight:600}
.n{text-align:right;font-variant-numeric:tabular-nums}
.destaque{font-size:19px;line-height:1.45;margin:18px 0}
.selo{display:inline-block;min-width:92px;text-align:center;font-size:13px;font-weight:600;padding:2px 8px;border-radius:4px;border:1px solid currentColor}
.critica{color:#7a0f1d;background:#fbe3e6}.alta{color:#8a3a06;background:#fdebdd}.media{color:#6b5200;background:#fbf1d0}.baixa{color:#1d4f7a;background:#e4eff8}.informativa{color:#46525e;background:#eef1f4}
ol.primeiro{padding-left:22px}ol.primeiro li{margin:12px 0}
.achado{break-inside:avoid-page;margin:26px 0;padding-left:14px;border-left:3px solid var(--linha)}
.achado h3{margin:6px 0}.achado dl{grid-template-columns:130px minmax(0,1fr);margin:10px 0}
pre{white-space:pre-wrap;font:13px/1.45 Consolas,monospace;background:#f3f5f7;padding:10px 12px;border-radius:4px;margin:8px 0}
.aviso{border:1px solid var(--linha);padding:12px 16px;border-radius:4px;margin:18px 0}
@page{size:A4;margin:18mm 16mm}
@media print{body{padding:0;max-width:none;font-size:11pt}h2{break-after:avoid}thead{display:table-header-group}tr{break-inside:avoid}.selo,pre{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
@media(max-width:560px){dl,.achado dl{grid-template-columns:minmax(0,1fr);gap:0}dd{margin-bottom:8px}}
"""


def _resumo(r: dict) -> str:
    total = sum(r["contagem"].values())
    if not r["concluidas"]:
        return "Nenhuma varredura foi concluída neste projeto até agora. Este relatório mostra só a autorização e o escopo."
    onde = f"{_plural(len(r['alvos']), 'alvo', 'alvos')} em {_plural(r['concluidas'], 'varredura concluída', 'varreduras concluídas')}"
    if not total:
        return f"Foram avaliados {onde}. Não há ponto em aberto. Isso não prova que o sistema é seguro: veja o que esta avaliação não cobre."
    graves = [f"{_plural(r['contagem'][s], um, varios)}" for s, um, varios in
              (("critica", "crítico", "críticos"), ("alta", "alto", "altos"), ("media", "médio", "médios")) if r["contagem"][s]]
    leves = r["contagem"]["baixa"] + r["contagem"]["informativa"]
    if leves:
        graves.append(f"{leves} de menor gravidade")
    lista = graves[0] if len(graves) == 1 else ", ".join(graves[:-1]) + " e " + graves[-1]
    return f"Foram avaliados {onde}. Há {_plural(total, 'ponto', 'pontos')} em aberto: {lista}."


def _marcas(a: dict, r: dict) -> list[str]:
    m = []
    if a["id"] in r["reabertos"]:
        m.append("Voltou: já tinha sido dado como corrigido.")
    if a["id"] in r["novos"]:
        m.append("Novo desde a varredura anterior dos mesmos alvos.")
    if a["id"] in r["sumiram"]:
        m.append("Não apareceu na varredura mais recente dos mesmos alvos: confira e marque como corrigido.")
    return m


def _achado(a: dict, r: dict) -> str:
    ev = r["evidencias"].get(a["id"])
    linhas = [("Onde", a["local"]), ("Confiança", a["confianca"]), ("Visto", f"de {_data(a['primeira_vez'])} a {_data(a['ultima_vez'])}"),
              ("O que é", a["descricao"]), ("Por que importa", a["impacto"]), ("Como corrigir", a["recomendacao"]), ("Limites", a["limitacoes"])]
    out = [f'<section class="achado"><p>{_selo(a["severidade"])}</p><h3>{a["id"]}. {_t(a["titulo"])}</h3>']
    out += [f"<p><strong>{_t(m)}</strong></p>" for m in _marcas(a, r)]
    out.append("<dl>" + "".join(f"<dt>{_t(k)}</dt><dd>{_t(v)}</dd>" for k, v in linhas if v) + "</dl>")
    if ev:
        texto = ev["conteudo_redigido"]
        cortado = len(texto) > EVIDENCIA_MAX
        out.append(f'<p class="fraca pequena">Evidência de {_data(ev["criada_em"])}, com segredos e dados pessoais já retirados:</p>'
                   f"<pre>{_t(texto[:EVIDENCIA_MAX])}{'…' if cortado else ''}</pre>")
    return "".join(out) + "</section>"


def _curtos(titulo: str, lista: list[dict], nota: str) -> str:
    if not lista:
        return ""
    corpo = "".join(f"<tr><td>{_selo(a['severidade'])}</td><td>{_t(a['titulo'])}<br><span class='fraca pequena'>{_t(a['local'])}</span></td>"
                    f"<td>{_t(a['status_justificativa'] or '—')}</td></tr>" for a in lista)
    return (f"<h2>{_t(titulo)} ({len(lista)})</h2><p>{_t(nota)}</p><table><thead><tr><th>Gravidade</th><th>Ponto</th><th>Justificativa</th></tr>"
            f"</thead><tbody>{corpo}</tbody></table>")


def html(r: dict, *, gerado_em: str, gerado_por: str, auditoria: dict) -> str:
    p, st = r["projeto"], r["por_status"]
    quando = "nenhuma concluída" if not r["de"] else _data(r["de"]) if _data(r["de"]) == _data(r["ate"]) else f"{_data(r['de'])} a {_data(r['ate'])}"
    ficha = [("Responsável", p["responsavel"]), ("Autorização", p["autorizacao_ref"]), ("Período autorizado", f"{_data(p['inicio'])} a {_data(p['fim'])}"),
             ("Varreduras", quando),
             ("Relatório", f"{_data(gerado_em)}, por {gerado_por}")]
    partes = ['<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
              # o arquivo sai do app: sem script e sem rede, mesmo que alguma coisa do alvo escapasse
              "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
              f'<meta name="referrer" content="no-referrer"><title>Relatório de segurança: {_t(p["nome"])}</title><style>{ESTILO}</style></head><body>',
              f'<p class="fraca">Relatório de avaliação de segurança. Confidencial.</p><h1>{_t(p["nome"])}</h1><p>{_t(p["objetivo"])}</p>',
              "<dl>" + "".join(f"<dt>{_t(k)}</dt><dd>{_t(v)}</dd>" for k, v in ficha) + "</dl>",
              f'<p class="destaque">{_t(_resumo(r))}</p>']
    if sum(r["contagem"].values()):
        partes.append("<table><thead><tr><th>Gravidade</th><th class='n'>Em aberto</th></tr></thead><tbody>"
                      + "".join(f"<tr><td>{_selo(s)}</td><td class='n'>{r['contagem'][s]}</td></tr>" for s in SEVERIDADES) + "</tbody></table>")
    mudou = [(len(r["novos"] & {a["id"] for a in st["aberto"]}), "novo", "novos"), (len(r["reabertos"]), "voltou depois de corrigido", "voltaram depois de corrigidos"),
             (len(r["sumiram"] & {a["id"] for a in st["aberto"]}), "não apareceu mais e espera confirmação", "não apareceram mais e esperam confirmação"),
             (len(st["corrigido"]), "corrigido", "corrigidos")]
    frases = [_plural(*m) for m in mudou if m[0]]
    if frases:
        partes.append(f"<p><strong>O que mudou:</strong> {_t('; '.join(frases))}.</p>")
    if r["primeiro"]:
        partes.append("<h2>O que fazer primeiro</h2><ol class='primeiro'>" + "".join(
            f"<li>{_selo(g['severidade'])} <strong>{_t(g['titulo'])}</strong>"
            + (f" <span class='fraca'>({_plural(g['lugares'], 'lugar', 'lugares')})</span>" if g["lugares"] > 1 else "")
            + f"<br>{_t(g['recomendacao'])}</li>" for g in r["primeiro"]) + "</ol>")
    partes.append('<div class="aviso"><p><strong>O que esta avaliação não cobre.</strong> Ela é passiva: observa respostas e lê código, e não tenta invadir. Falha que '
                  "só aparece com ataque, com outro usuário ou em outra página fica de fora. Um achado também pode ser falso positivo. Um relatório sem "
                  "pontos em aberto não é um certificado.</p></div>")
    partes.append(f"<h2>Pontos em aberto ({len(st['aberto'])})</h2>" + ("".join(_achado(a, r) for a in st["aberto"]) or "<p>Nenhum.</p>"))
    partes.append(_curtos("Riscos aceitos", st["aceito"], "Pontos que o responsável decidiu manter, com o motivo."))
    partes.append(_curtos("Corrigidos", st["corrigido"], "Se um deles voltar a aparecer numa varredura, volta sozinho para os pontos em aberto."))
    partes.append(_curtos("Falsos positivos", st["falso_positivo"], "Apontados pela ferramenta e descartados por uma pessoa, com o motivo."))
    itens = "".join(f"<tr><td>{'Incluído' if i['efeito'] == 'incluir' else 'Excluído'}</td><td>{_t(i['tipo'])}</td><td>{_t(i['valor'])}</td></tr>" for i in r["escopo"])
    partes.append("<h2>Como foi feito</h2><h3>Escopo autorizado</h3>" + (f"<table><thead><tr><th>Efeito</th><th>Tipo</th><th>Valor</th></tr></thead><tbody>{itens}</tbody></table>"
                                                                      if itens else "<p>Nenhum item no escopo.</p>"))
    linhas = "".join(f"<tr><td class='n'>{e['id']}</td><td>{_t(FERRAMENTAS.get(e['ferramenta'], e['ferramenta']))}</td><td>{_data(e['iniciada_em'])}</td>"
                     f"<td>{_t(str(e['estado']).replace('_', ' '))}</td><td class='n'>{_t(json.loads(e['resumo_json'] or '{}').get('requisicoes', '—'))}</td></tr>"
                     for e in r["execucoes"])
    partes.append("<h3>Varreduras</h3>" + (f"<table><thead><tr><th class='n'>Nº</th><th>Ferramenta</th><th>Data</th><th>Situação</th><th class='n'>Requisições</th></tr></thead>"
                                           f"<tbody>{linhas}</tbody></table>" if linhas else "<p>Nenhuma.</p>"))
    integra = f"íntegra, com {auditoria['total']} registros" if auditoria["integra"] else f"COM FALHA no registro {auditoria['primeira_quebra']}: confira antes de usar este relatório"
    partes.append(f"<h3>Trilha de auditoria</h3><p>Cada pedido, aprovação e varredura ficou registrado numa trilha encadeada, que estava {_t(integra)}. "
                  f"Último registro: <code>{_t(auditoria['ultimo_hash'] or '—')}</code>. O SHA-256 deste arquivo também fica na trilha do SentinelScope: quem tiver "
                  "o arquivo pode pedir a conferência.</p>")
    return "".join(partes) + "</body></html>\n"
