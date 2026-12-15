// SentinelScope — protótipo. Tudo roda nesta página, com os DADOS FICTÍCIOS de dados-ficticios.js.
// Nenhuma requisição de rede é feita: não há fetch, XHR nem recurso externo.
"use strict";

(function () {
  const D = window.DADOS;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const el = (tag, attrs = {}, ...filhos) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
    }
    for (const f of filhos) e.append(f);
    return e;
  };
  const SEV = [
    ["critica", "Crítica"], ["alta", "Alta"], ["media", "Média"], ["baixa", "Baixa"], ["informativa", "Informativa"],
  ];
  const ROT_SEV = Object.fromEntries(SEV);
  const ROT_STATUS = { aberto: "Aberto", aceito: "Aceito", corrigido: "Corrigido", falso_positivo: "Falso positivo" };
  const selo = (sev) => el("span", { class: `sev sev-${sev}`, text: ROT_SEV[sev] });
  const fraseCriacao = () => `Confirmo que tenho autorização por escrito para avaliar os ativos do projeto ${D.projeto.nome}`;
  const fraseExecucao = () =>
    `Confirmo que esta execução está dentro do escopo e do período autorizados do projeto ${D.projeto.nome}`;

  // ------------------------------------------------------------------ navegação
  const secoes = $$("main > section");
  function mostrar() {
    const id = (location.hash || "#visao-geral").slice(1);
    if (id === "conteudo") return; // link "Pular para o conteúdo": não troca de seção
    // a rota (#achados) não é o id da seção (s-achados): assim o navegador não rola sozinho até a âncora
    const alvo = secoes.find((s) => s.dataset.rota === id) || secoes[0];
    for (const s of secoes) s.hidden = s !== alvo;
    for (const a of $$(".menu a")) {
      if (a.getAttribute("href") === `#${alvo.dataset.rota}`) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    $("#conteudo").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  window.addEventListener("hashchange", mostrar);

  // ------------------------------------------------------------------ visão geral
  function cartoes() {
    const abertos = D.achados.filter((a) => a.status === "aberto");
    const itens = [
      ["Projeto ativo", "1", "período até " + D.projeto.fim],
      ["Itens no escopo", String(D.escopo.length), `${D.escopo.filter((i) => i.efeito === "excluir").length} exclusões`],
      ["Achados abertos", String(abertos.length), `${abertos.filter((a) => a.sev === "critica").length} críticos`],
      ["Bloqueios de escopo hoje", String(D.bloqueiosRecentes.length), "nenhuma conexão feita a eles"],
    ];
    $("#cartoes").replaceChildren(...itens.map(([r, v, n]) =>
      el("div", { class: "cartao" }, el("div", { class: "rotulo", text: r }), el("div", { class: "valor", text: v }),
        el("div", { class: "nota", text: n }))));
  }

  function grafico() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = (tag, attrs = {}) => {
      const e = document.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
      return e;
    };
    const abertos = D.achados.filter((a) => a.status === "aberto");
    const total = abertos.length;
    const dados = SEV.map(([id, rotulo]) => ({ id, rotulo, n: abertos.filter((a) => a.sev === id).length }));
    const maximo = Math.max(...dados.map((d) => d.n), 1);
    const passo = maximo <= 5 ? 1 : maximo <= 12 ? 2 : 5;
    const topo = Math.ceil(maximo / passo) * passo;
    const L = 520, rotX = 96, area = 370, alt = 20, vao = 14, cima = 8;
    const H = cima + dados.length * (alt + vao) + 18;
    const raiz = svg("svg", { viewBox: `0 0 ${L} ${H}`, "aria-hidden": "true" });
    const x = (v) => rotX + (v / topo) * area;
    for (let v = 0; v <= topo; v += passo) {
      raiz.append(svg("line", { class: v === 0 ? "linha-base" : "grade-linha", x1: x(v), x2: x(v), y1: cima - 4,
        y2: H - 18 }));
      const t = svg("text", { class: "rot-grade", x: x(v), y: H - 4, "text-anchor": "middle" });
      t.textContent = String(v);
      raiz.append(t);
    }
    const dica = el("div", { class: "dica", hidden: true });
    const caixa = $("#grafico");
    dados.forEach((d, i) => {
      const y = cima + i * (alt + vao);
      const rot = svg("text", { class: "rot-eixo", x: rotX - 10, y: y + alt / 2 + 4, "text-anchor": "end" });
      rot.textContent = d.rotulo;
      raiz.append(rot);
      const w = Math.max(x(d.n) - rotX, d.n ? 2 : 0);
      if (w > 0) {
        const r = Math.min(4, w); // ponta arredondada só no fim do dado; a base fica reta, presa à linha de base
        const caminho = `M${rotX},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${alt - 2 * r} a${r},${r} 0 0 1 -${r},${r} h-${w - r} z`;
        raiz.append(svg("path", { class: "barra", d: caminho, fill: `var(--sev-${d.id})`, "data-sev": d.id }));
      }
      const val = svg("text", { class: "rot-valor", x: rotX + w + 6, y: y + alt / 2 + 4 });
      val.textContent = String(d.n);
      raiz.append(val);
      const alvo = svg("rect", { class: "alvo-hover", x: 0, y: y - vao / 2, width: L, height: alt + vao, tabindex: "0",
        "aria-label": `${d.rotulo}: ${d.n} achados abertos` });
      const mostrarDica = (cx, cy) => {
        const pct = total ? Math.round((d.n / total) * 100) : 0;
        dica.textContent = `${d.rotulo}: ${d.n} achado${d.n === 1 ? "" : "s"} aberto${d.n === 1 ? "" : "s"} (${pct}%)`;
        dica.hidden = false;
        const b = caixa.getBoundingClientRect();
        dica.style.left = `${Math.min(cx - b.left + 12, b.width - dica.offsetWidth - 4)}px`;
        dica.style.top = `${cy - b.top - 36}px`;
        caixa.classList.add("com-foco");
        $$(".barra", raiz).forEach((p) => p.classList.toggle("em-foco", p.dataset.sev === d.id));
      };
      const esconder = () => { dica.hidden = true; caixa.classList.remove("com-foco"); };
      alvo.addEventListener("pointermove", (ev) => mostrarDica(ev.clientX, ev.clientY));
      alvo.addEventListener("pointerleave", esconder);
      alvo.addEventListener("focus", () => {
        const b = alvo.getBoundingClientRect();
        mostrarDica(b.left + rotX + w, b.top + vao / 2);
      });
      alvo.addEventListener("blur", esconder);
      raiz.append(alvo);
    });
    caixa.replaceChildren(raiz, dica);
    $("#grafico-resumo").textContent = "Achados abertos por severidade: " +
      dados.map((d) => `${d.rotulo} ${d.n}`).join(", ") + ".";
    const tabela = el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Severidade" }),
      el("th", { class: "num", text: "Achados abertos" }), el("th", { class: "num", text: "Parcela" }))),
      el("tbody", {}, ...dados.map((d) => el("tr", {}, el("td", {}, selo(d.id)), el("td", { class: "num", text: String(d.n) }),
        el("td", { class: "num", text: `${total ? Math.round((d.n / total) * 100) : 0}%` })))));
    $("#grafico-tabela").replaceChildren(tabela);
  }

  $("#alternar-tabela").addEventListener("click", (ev) => {
    const tabela = $("#grafico-tabela");
    tabela.hidden = !tabela.hidden;
    $("#grafico").hidden = !tabela.hidden;
    ev.currentTarget.setAttribute("aria-pressed", String(!tabela.hidden));
    ev.currentTarget.textContent = tabela.hidden ? "Ver como tabela" : "Ver como gráfico";
  });

  function atividades() {
    $("#atividades").replaceChildren(...D.atividades.map((a) =>
      el("li", {}, el("time", { text: a.hora }), el("span", { text: a.texto }))));
  }

  // ------------------------------------------------------------------ alvos e escopo
  function tabelaEscopo() {
    $("#tabela-escopo").replaceChildren(...D.escopo.map((i) => el("tr", {},
      el("td", {}, el("span", { class: `estado ${i.efeito === "excluir" ? "bloqueado" : "ok"}`,
        text: i.efeito === "excluir" ? "Excluído" : "Incluído" })),
      el("td", { text: i.tipo }), el("td", { class: "mono", text: i.valor }), el("td", { text: i.obs || "—" }))));
    $("#tabela-bloqueios").replaceChildren(...D.bloqueiosRecentes.map((b) => el("tr", {},
      el("td", { class: "mono", text: b.alvo }), el("td", {}, el("span", { class: "estado bloqueado", text: "Bloqueado" }),
        document.createTextNode(" " + b.motivo)))));
  }

  // Amostra das regras do validador (o validador de verdade é sentinelscope/escopo.py).
  const SUFIXOS = ["com", "net", "org", "br", "com.br", "gov.br", "org.br", "net.br", "co.uk", "github.io", "example"];
  const PRIVADAS = [/^10\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^127\./];
  function checarItem(efeito, tipo, valor) {
    const v = valor.trim().toLowerCase();
    if (!v) return "valor vazio";
    if (/[\s\\%]/.test(v) || v.includes("@")) return "caractere proibido (espaço, barra invertida, %, ou usuario@host)";
    const ipCanonico = (s) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s);
    if (efeito === "excluir") return null; // exclusão larga é permitida: só bloqueia mais
    if (tipo === "curinga") {
      if (!/^\*\.[a-z0-9.-]+$/.test(v)) return "curinga só na forma *.dominio";
      if (SUFIXOS.includes(v.slice(2)) || !v.slice(2).includes(".")) return "curinga largo demais (sufixo público)";
    }
    if (tipo === "ip" && !ipCanonico(v)) return "IP em notação não canônica ou inválida (decimal, octal, hexadecimal)";
    if (tipo === "rede") {
      const [ip, pref] = v.split("/");
      if (!ipCanonico(ip || "") || !/^\d+$/.test(pref || "")) return "rede inválida (use a forma a.b.c.d/nn)";
      const privada = PRIVADAS.some((r) => r.test(ip));
      if (Number(pref) < (privada ? 16 : 24)) return `rede ${privada ? "privada" : "pública"} larga demais (mínimo /${privada ? 16 : 24})`;
      if (/^(0|169\.254|22[4-9]|23\d|24\d|25[0-5])\./.test(ip)) return "faixa sempre proibida (inclui metadados de nuvem)";
    }
    if (tipo === "porta") {
      const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(v);
      if (!m) return "porta ou faixa inválida";
      const a = Number(m[1]), b = Number(m[2] || m[1]);
      if (a < 1 || b > 65535 || b < a) return "faixa de portas inválida";
      if (b - a + 1 > 100) return "faixa de portas larga demais (máximo 100)";
    }
    if (tipo === "dominio" && (ipCanonico(v) || /^\d+$/.test(v))) return "isto é um IP: use o tipo IP";
    if (tipo === "url" && !/^https?:\/\/[a-z0-9.[\]:-]+(\/[^?#]*)?$/.test(v)) return "URL precisa ser http(s)://host/caminho, sem consulta";
    return null;
  }

  $("#form-item").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const efeito = $("#i-efeito").value, tipo = $("#i-tipo").value, valor = $("#i-valor").value;
    const erro = checarItem(efeito, tipo, valor);
    const msg = $("#msg-item");
    if (erro) {
      msg.textContent = `Recusado: ${erro}.`;
      return;
    }
    D.escopo.push({ efeito, tipo, valor: valor.trim().toLowerCase(), obs: "adicionado no protótipo (não salvo)" });
    tabelaEscopo();
    msg.textContent = "Item adicionado só nesta página (protótipo: nada é salvo).";
    $("#i-valor").value = "";
  });

  $("#form-autorizacao").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const msg = $("#msg-autorizacao");
    const faltando = [["#a-resp", "responsável"], ["#a-ref", "documento"], ["#a-ini", "início"], ["#a-fim", "fim"],
      ["#a-obj", "objetivo"]].filter(([s]) => !$(s).value.trim()).map(([, n]) => n);
    if (faltando.length) { msg.textContent = `Faltam: ${faltando.join(", ")}.`; return; }
    if ($("#a-ini").value >= $("#a-fim").value) { msg.textContent = "O início precisa ser antes do fim."; return; }
    if ($("#a-frase").value.trim().replace(/\s+/g, " ") !== fraseCriacao()) {
      msg.textContent = "Sem a confirmação exata, o projeto não é criado.";
      return;
    }
    msg.textContent = "Autorização conferida (protótipo: nada é salvo).";
  });

  // ------------------------------------------------------------------ descoberta
  function tabelaAtivos() {
    $("#tabela-ativos").replaceChildren(...D.ativos.map((a, i) => {
      const estado = el("span", { class: `estado ${a.estado === "bloqueado" ? "bloqueado" : a.estado === "aprovado" ? "ok" : ""}`,
        text: { proposto: "Proposto", aprovado: "Aprovado", rejeitado: "Rejeitado", bloqueado: "Bloqueado pelo escopo" }[a.estado] });
      let acao;
      if (a.estado === "proposto") {
        const ap = el("button", { type: "button", text: "Aprovar" });
        const rj = el("button", { type: "button", text: "Rejeitar" });
        ap.addEventListener("click", () => { D.ativos[i].estado = "aprovado"; tabelaAtivos(); passoAtivos(); });
        rj.addEventListener("click", () => { D.ativos[i].estado = "rejeitado"; tabelaAtivos(); });
        acao = el("div", { class: "botoes" }, ap, rj);
      } else {
        acao = document.createTextNode(a.motivo || "—");
      }
      return el("tr", {}, el("td", { class: "mono", text: a.valor }), el("td", { class: "mono", text: a.ips }),
        el("td", { text: a.origem }), el("td", {}, estado), el("td", {}, acao));
    }));
  }

  // ------------------------------------------------------------------ assistente e execução simulada
  let passo = 1;
  const PASSOS = 6;
  function passoAtivos() {
    const aprovados = D.ativos.filter((a) => a.estado === "aprovado");
    $("#w-ativos").replaceChildren(...aprovados.map((a) =>
      el("label", { class: "opcao" }, el("input", { type: "checkbox", checked: true, value: a.valor }),
        document.createTextNode(`${a.valor} (${a.ips})`))),
    el("p", { class: "ajuda", text: "Ativos propostos, rejeitados ou bloqueados pelo escopo não aparecem aqui." }));
  }
  function atualizarPassos() {
    $$(".passo").forEach((p) => { p.hidden = Number(p.dataset.passo) !== passo; });
    $$("#passos li").forEach((li, i) => {
      if (i + 1 === passo) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
      li.classList.toggle("feito", i + 1 < passo);
    });
    $("#w-voltar").disabled = passo === 1;
    $("#w-avancar").textContent = passo === PASSOS ? "Enviar para aprovação e simular" : "Avançar";
  }
  function conferirPasso() {
    if (passo === 2 && !$$("#w-ativos input:checked").length) return "escolha pelo menos um ativo aprovado";
    if (passo === 4) {
      const tetos = [["#w-taxa", 10], ["#w-conc", 4], ["#w-total", 5000], ["#w-alvo", 500], ["#w-dur", 60]];
      for (const [s, teto] of tetos) {
        const v = Number($(s).value);
        if (!(v > 0)) return "todo limite precisa ser maior que zero";
        if (v > teto) return `valor acima do teto (${teto}) é recusado, não ajustado`;
      }
    }
    if (passo === 5 && (!$("#w-ini").value || !$("#w-fim").value || $("#w-ini").value >= $("#w-fim").value))
      return "defina a janela com início antes do fim";
    if (passo === 6) {
      if ($("#w-frase").value.trim().replace(/\s+/g, " ") !== fraseExecucao()) return "a confirmação não confere: nada é executado";
      if (!$("#w-just").value.trim()) return "a aprovação precisa de justificativa";
    }
    return null;
  }
  $("#w-voltar").addEventListener("click", () => { passo = Math.max(1, passo - 1); $("#msg-assistente").textContent = ""; atualizarPassos(); });
  $("#w-avancar").addEventListener("click", () => {
    const erro = conferirPasso();
    $("#msg-assistente").textContent = erro ? `Não dá para seguir: ${erro}.` : "";
    if (erro) return;
    if (passo < PASSOS) { passo += 1; atualizarPassos(); return; }
    $("#msg-assistente").textContent = "Aprovado por Carla Lima (fictícia). Simulação iniciada — nenhuma requisição real.";
    simular();
  });

  let temporizador = null, indice = 0, pausada = false;
  function simular() {
    clearInterval(temporizador);
    indice = 0; pausada = false;
    $("#painel-execucao").hidden = false;
    $("#eventos").replaceChildren();
    $("#estado-execucao").textContent = "executando";
    $("#b-pausar").disabled = false; $("#b-retomar").disabled = true; $("#b-parar").disabled = false;
    temporizador = setInterval(() => {
      if (pausada) return;
      const [tipo, texto] = D.eventosExecucao[indice];
      $("#eventos").append(el("li", { class: tipo === "bloqueado" ? "bloqueado" : "", text: texto }));
      indice += 1;
      const pct = Math.round((indice / D.eventosExecucao.length) * 100);
      $("#barra-progresso").style.width = `${pct}%`;
      $(".progresso").setAttribute("aria-valuenow", String(pct));
      if (indice >= D.eventosExecucao.length) terminar("concluída");
    }, 900);
  }
  function terminar(estado) {
    clearInterval(temporizador);
    $("#estado-execucao").textContent = estado;
    $("#b-pausar").disabled = true; $("#b-retomar").disabled = true; $("#b-parar").disabled = true;
  }
  $("#b-pausar").addEventListener("click", () => {
    pausada = true; $("#estado-execucao").textContent = "pausada";
    $("#b-pausar").disabled = true; $("#b-retomar").disabled = false;
    $("#eventos").append(el("li", { text: "Pausada pelo operador: nenhuma requisição nova começa." }));
  });
  $("#b-retomar").addEventListener("click", () => {
    pausada = false; $("#estado-execucao").textContent = "executando";
    $("#b-pausar").disabled = false; $("#b-retomar").disabled = true;
  });
  $("#b-parar").addEventListener("click", () => {
    $("#eventos").append(el("li", { class: "bloqueado", text: "PARADA imediata pelo operador; registrada na auditoria." }));
    terminar("parada");
  });

  // ------------------------------------------------------------------ achados
  function filtrosAchados() {
    const ativos = [...new Set(D.achados.map((a) => a.ativo))].sort();
    $("#f-ativo").append(...ativos.map((a) => el("option", { value: a, text: a })));
    for (const s of ["#f-sev", "#f-ativo", "#f-status"]) $(s).addEventListener("change", tabelaAchados);
  }
  function tabelaAchados() {
    const fs = $("#f-sev").value, fa = $("#f-ativo").value, ft = $("#f-status").value;
    const ordem = Object.fromEntries(SEV.map(([id], i) => [id, i]));
    const lista = D.achados.filter((a) => (!fs || a.sev === fs) && (!fa || a.ativo === fa) && (!ft || a.status === ft))
      .sort((a, b) => ordem[a.sev] - ordem[b.sev] || a.id - b.id);
    $("#tabela-achados").replaceChildren(...lista.map((a) => {
      const tr = el("tr", { class: "clicavel", tabindex: "0" }, el("td", {}, selo(a.sev)), el("td", { text: `#${a.id} ${a.titulo}` }),
        el("td", { class: "mono", text: a.ativo }), el("td", { text: a.ferramenta }),
        el("td", {}, el("span", { class: "estado", text: ROT_STATUS[a.status] })));
      const abrir = () => detalhe(a);
      tr.addEventListener("click", abrir);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); abrir(); } });
      return tr;
    }));
  }
  function evidenciaComMarcas(texto) {
    const pre = el("pre", { class: "evidencia" });
    texto.split(/(\[REDIGIDO\])/).forEach((parte) =>
      pre.append(parte === "[REDIGIDO]" ? el("span", { class: "redigido", text: "[REDIGIDO]" }) : document.createTextNode(parte)));
    return pre;
  }
  function detalhe(a) {
    const caixa = $("#detalhe-achado");
    const status = el("select", { id: "d-status" }, ...Object.entries(ROT_STATUS).map(([v, r]) =>
      el("option", { value: v, text: r, selected: v === a.status })));
    const just = el("input", { id: "d-just", autocomplete: "off" });
    const msg = el("p", { class: "mensagem", role: "status" });
    const salvar = el("button", { type: "button", text: "Salvar status" });
    salvar.addEventListener("click", () => {
      if (!just.value.trim()) { msg.textContent = "Toda mudança de status exige justificativa."; return; }
      a.status = status.value;
      msg.textContent = `Status alterado para “${ROT_STATUS[a.status]}” (protótipo: só nesta página; no app vai para a auditoria).`;
      tabelaAchados(); grafico(); cartoes();
    });
    const dl = el("dl", { class: "detalhe" });
    for (const [r, v] of [["Severidade", selo(a.sev)], ["Confiança", a.confianca], ["Ativo", a.ativo], ["Local", a.local],
      ["Ferramenta", a.ferramenta], ["Impacto", a.impacto], ["Recomendação", a.recomendacao], ["Limitações", a.limitacoes]]) {
      dl.append(el("dt", { text: r }), el("dd", {}, typeof v === "string" ? document.createTextNode(v) : v));
    }
    caixa.replaceChildren(el("h2", { text: `#${a.id} ${a.titulo}` }), dl, el("h3", { text: "Evidência (redigida)" }),
      evidenciaComMarcas(a.evidencia),
      el("div", { class: "aviso", text: "Possível falso positivo: confira a evidência e as limitações antes de priorizar." }),
      el("div", { class: "campos" }, el("div", {}, el("label", { for: "d-status", text: "Status" }), status),
        el("div", {}, el("label", { for: "d-just", text: "Justificativa (obrigatória)" }), just)),
      el("div", { class: "botoes" }, salvar), msg);
    caixa.hidden = false;
    caixa.focus();
  }

  // ------------------------------------------------------------------ evidências, remediação, relatórios, integrações, auditoria
  function evidencias() {
    $("#lista-evidencias").replaceChildren(...D.achados.slice(0, 7).map((a) => el("div", { class: "painel" },
      el("h3", {}, selo(a.sev), document.createTextNode(` #${a.id} ${a.titulo}`)),
      el("p", { class: "ajuda", text: `${a.ferramenta} · ${a.ativo} · retida por 90 dias` }), evidenciaComMarcas(a.evidencia))));
  }
  function quadro() {
    $("#quadro").replaceChildren(...["a fazer", "em andamento", "feito"].map((c) => el("div", { class: "coluna-quadro" },
      el("h3", { text: c[0].toUpperCase() + c.slice(1) }),
      ...D.remediacoes.filter((r) => r.coluna === c).map((r) => {
        const t = el("div", { class: "tarefa" }, el("strong", { text: r.titulo }),
          el("div", { class: "ajuda", text: `${r.responsavel} · ${r.prazo}` }));
        if (c !== "a fazer") {
          const b = el("button", { type: "button", text: "Revalidar (passivo, simulado)" });
          b.addEventListener("click", () => { b.disabled = true; b.textContent = "Revalidação simulada: resolvido"; });
          t.append(el("div", { class: "botoes" }, b));
        }
        return t;
      }))));
  }
  function relatorios() {
    $("#tabela-relatorios").replaceChildren(...D.relatorios.map((r) => el("tr", {}, el("td", { text: r.nome }),
      el("td", { text: r.data }), el("td", { text: r.formatos }), el("td", { text: r.por }))));
    for (const b of $$("[data-exportar]")) {
      b.addEventListener("click", () => {
        const formato = b.dataset.exportar;
        const linhas = D.achados.map((a) => ({ id: a.id, severidade: ROT_SEV[a.sev], titulo: a.titulo, ativo: a.ativo,
          status: ROT_STATUS[a.status], ferramenta: a.ferramenta, evidencia: a.evidencia }));
        const texto = formato === "json"
          ? JSON.stringify({ aviso: "DADOS FICTÍCIOS do protótipo", projeto: D.projeto.nome, achados: linhas }, null, 2)
          : ["id;severidade;titulo;ativo;status;ferramenta"].concat(linhas.map((l) =>
            [l.id, l.severidade, l.titulo, l.ativo, l.status, l.ferramenta].map((c) => `"${String(c).replace(/"/g, '""')}"`).join(";"))).join("\n");
        const url = URL.createObjectURL(new Blob([texto], { type: formato === "json" ? "application/json" : "text/csv" }));
        const a = el("a", { href: url, download: `sentinelscope-ficticio.${formato}` });
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }
  }
  function integracoes() {
    $("#grade-integracoes").replaceChildren(...D.integracoes.map(([nome, org, fin, risco, motivo]) => el("div", { class: "painel" },
      el("div", { class: "cabecalho" }, el("h3", { text: nome }), el("span", { class: "estado desligada", text: "Desligada" })),
      el("p", { class: "ajuda", text: `${org !== "—" ? org + " · " : ""}${fin} · risco ${risco}` }),
      el("p", { text: motivo }),
      el("p", { class: "ajuda", text: "Opções, licença e versão: a confirmar na documentação oficial antes de ligar." }))));
  }
  function auditoria() {
    $("#tabela-auditoria").replaceChildren(...D.auditoria.map(([h, u, a, f, r, hash]) => el("tr", {},
      el("td", { class: "mono", text: h }), el("td", { text: u }), el("td", { class: "mono", text: a }), el("td", { text: f }),
      el("td", {}, el("span", { class: `estado ${r === "ok" ? "ok" : "bloqueado"}`, text: r })),
      el("td", { class: "mono", text: hash }))));
  }

  // ------------------------------------------------------------------ início
  $$("[data-projeto-nome]").forEach((e) => { e.textContent = D.projeto.nome; });
  $$("[data-projeto-periodo]").forEach((e) => { e.textContent = `Autorizado de ${D.projeto.inicio} a ${D.projeto.fim} · ${D.projeto.autorizacao}`; });
  $$("[data-projeto-janela]").forEach((e) => { e.textContent = `A janela precisa caber no período autorizado (${D.projeto.inicio} a ${D.projeto.fim}; ${D.projeto.janela}).`; });
  $("#a-frase-ajuda").textContent = `Frase: “${fraseCriacao()}”`;
  $("#w-frase-ajuda").textContent = `Frase: “${fraseExecucao()}”`;
  cartoes(); grafico(); atividades(); tabelaEscopo(); tabelaAtivos(); passoAtivos(); atualizarPassos();
  filtrosAchados(); tabelaAchados(); evidencias(); quadro(); relatorios(); integracoes(); auditoria();
  mostrar();
})();
